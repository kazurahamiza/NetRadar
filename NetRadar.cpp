#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <psapi.h>
#include <string>
#include <vector>
#include <deque>
#include <sstream>
#include <iomanip>
#include <cmath>
#include <algorithm>

#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "psapi.lib")

struct ConnEntry {
    std::string proto;
    std::string procName;
    DWORD pid;
    std::string remoteIp;
    unsigned short remotePort;
    std::string state;
};

static const int MAX_SAMPLES = 90;
static std::deque<int> g_pingHistory;
static std::vector<ConnEntry> g_conns;
static int g_lastPing = -1;
static int g_minPing = 9999;
static int g_maxPing = 0;
static double g_jitter = 0.0;
static std::string g_targetIp = "1.1.1.1";
static HANDLE g_icmpHandle = INVALID_HANDLE_VALUE;

std::string IpToStr(DWORD addr) {
    struct in_addr in;
    in.S_un.S_addr = addr;
    char buf[INET_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET, &in, buf, sizeof(buf));
    return std::string(buf);
}

std::string GetProcName(DWORD pid) {
    if (pid == 0) return "System Idle";
    if (pid == 4) return "System";
    HANDLE hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hProc) return "PID:" + std::to_string(pid);
    char buf[MAX_PATH] = {0};
    DWORD sz = MAX_PATH;
    std::string name = "PID:" + std::to_string(pid);
    if (QueryFullProcessImageNameA(hProc, 0, buf, &sz)) {
        std::string full(buf);
        size_t pos = full.find_last_of("\\/");
        name = (pos != std::string::npos) ? full.substr(pos + 1) : full;
    }
    CloseHandle(hProc);
    return name;
}

std::string TcpStateToStr(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_LISTEN: return "LISTEN";
        case MIB_TCP_STATE_ESTAB: return "ESTAB";
        case MIB_TCP_STATE_SYN_SENT: return "SYN_SENT";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_TIME_WAIT: return "TIME_WAIT";
        default: return "OTHER";
    }
}

void UpdatePing() {
    if (g_icmpHandle == INVALID_HANDLE_VALUE) {
        g_icmpHandle = IcmpCreateFile();
    }
    if (g_icmpHandle == INVALID_HANDLE_VALUE) return;

    struct in_addr destIp;
    inet_pton(AF_INET, g_targetIp.c_str(), &destIp);

    char sendData[32] = "NetRadarPing";
    DWORD replySize = sizeof(ICMP_ECHO_REPLY) + sizeof(sendData) + 8;
    std::vector<BYTE> replyBuf(replySize, 0);

    DWORD ret = IcmpSendEcho(g_icmpHandle, destIp.S_un.S_addr, sendData, sizeof(sendData), NULL, replyBuf.data(), replySize, 800);
    int rtt = -1;
    if (ret > 0) {
        auto* reply = reinterpret_cast<PICMP_ECHO_REPLY>(replyBuf.data());
        if (reply->Status == IP_SUCCESS) {
            rtt = (int)reply->RoundTripTime;
        }
    }

    if (rtt >= 0 && g_lastPing >= 0) {
        double diff = std::abs(rtt - g_lastPing);
        g_jitter = g_jitter * 0.7 + diff * 0.3;
    }
    g_lastPing = rtt;
    if (rtt >= 0) {
        if (rtt < g_minPing) g_minPing = rtt;
        if (rtt > g_maxPing) g_maxPing = rtt;
    }
    g_pingHistory.push_back(rtt);
    if ((int)g_pingHistory.size() > MAX_SAMPLES) {
        g_pingHistory.pop_front();
    }
}

void UpdateConnections() {
    g_conns.clear();
    DWORD size = 0;
    GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size > 0) {
        std::vector<BYTE> buf(size);
        if (GetExtendedTcpTable(buf.data(), &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
            auto* table = reinterpret_cast<PMIB_TCPTABLE_OWNER_PID>(buf.data());
            for (DWORD i = 0; i < table->dwNumEntries; ++i) {
                auto& row = table->table[i];
                if (row.dwState != MIB_TCP_STATE_ESTAB) continue;
                std::string rip = IpToStr(row.dwRemoteAddr);
                if (rip == "127.0.0.1" || rip == "0.0.0.0") continue;
                ConnEntry e;
                e.proto = "TCP";
                e.pid = row.dwOwningPid;
                e.procName = GetProcName(e.pid);
                e.remoteIp = rip;
                e.remotePort = ntohs((u_short)row.dwRemotePort);
                e.state = TcpStateToStr(row.dwState);
                g_conns.push_back(e);
            }
        }
    }
    std::sort(g_conns.begin(), g_conns.end(), [](const ConnEntry& a, const ConnEntry& b) {
        return a.procName < b.procName;
    });
}

void DrawRadar(HDC hdc, RECT rc) {
    HBRUSH bgBrush = CreateSolidBrush(RGB(14, 17, 22));
    FillRect(hdc, &rc, bgBrush);
    DeleteObject(bgBrush);

    SetBkMode(hdc, TRANSPARENT);
    HFONT hFontTitle = CreateFontA(20, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Consolas");
    HFONT hFontMono = CreateFontA(15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, ANSI_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, "Consolas");

    SelectObject(hdc, hFontTitle);
    SetTextColor(hdc, RGB(0, 230, 150));
    std::string header = "NET RADAR // TARGET: " + g_targetIp;
    TextOutA(hdc, 20, 16, header.c_str(), (int)header.size());

    SelectObject(hdc, hFontMono);
    std::ostringstream stats;
    stats << "PING: " << (g_lastPing >= 0 ? std::to_string(g_lastPing) + " ms" : "TIMEOUT")
          << "   |   MIN: " << (g_minPing < 9999 ? std::to_string(g_minPing) : "-") << " ms"
          << "   |   MAX: " << g_maxPing << " ms"
          << "   |   JITTER: " << std::fixed << std::setprecision(1) << g_jitter << " ms";
    SetTextColor(hdc, (g_lastPing < 0 || g_lastPing > 100) ? RGB(255, 90, 90) : RGB(220, 230, 240));
    std::string statsStr = stats.str();
    TextOutA(hdc, 20, 44, statsStr.c_str(), (int)statsStr.size());

    // Graph Box
    RECT gRect = { 20, 74, rc.right - 20, 234 };
    HBRUSH graphBg = CreateSolidBrush(RGB(20, 24, 31));
    FillRect(hdc, &gRect, graphBg);
    DeleteObject(graphBg);

    HPEN gridPen = CreatePen(PS_SOLID, 1, RGB(40, 48, 60));
    SelectObject(hdc, gridPen);
    SelectObject(hdc, GetStockObject(NULL_BRUSH));
    Rectangle(hdc, gRect.left, gRect.top, gRect.right, gRect.bottom);
    for (int y = gRect.top + 40; y < gRect.bottom; y += 40) {
        MoveToEx(hdc, gRect.left, y, NULL);
        LineTo(hdc, gRect.right, y);
    }
    DeleteObject(gridPen);

    if (!g_pingHistory.empty()) {
        int graphW = gRect.right - gRect.left - 10;
        int graphH = gRect.bottom - gRect.top - 16;
        int maxScale = std::max(100, g_maxPing + 20);
        int stepX = std::max(1, graphW / MAX_SAMPLES);

        HPEN linePen = CreatePen(PS_SOLID, 2, RGB(0, 220, 140));
        SelectObject(hdc, linePen);
        bool started = false;
        for (size_t i = 0; i < g_pingHistory.size(); ++i) {
            int val = g_pingHistory[i];
            int x = gRect.left + 5 + (int)(i * stepX);
            if (val < 0) {
                started = false;
                continue;
            }
            int y = gRect.bottom - 8 - (val * graphH) / maxScale;
            if (y < gRect.top + 6) y = gRect.top + 6;
            if (!started) {
                MoveToEx(hdc, x, y, NULL);
                started = true;
            } else {
                LineTo(hdc, x, y);
            }
        }
        DeleteObject(linePen);
    }

    // Connections Table
    int y = 254;
    SetTextColor(hdc, RGB(120, 180, 255));
    std::string colHdr = "PROTO   PROCESS                      PID      REMOTE IP:PORT             STATE";
    TextOutA(hdc, 20, y, colHdr.c_str(), (int)colHdr.size());
    y += 22;

    SetTextColor(hdc, RGB(200, 210, 220));
    int maxRows = (rc.bottom - y - 10) / 18;
    for (int i = 0; i < (int)g_conns.size() && i < maxRows; ++i) {
        const auto& c = g_conns[i];
        std::ostringstream row;
        row << std::left << std::setw(8) << c.proto
            << std::setw(29) << (c.procName.size() > 27 ? c.procName.substr(0, 27) : c.procName)
            << std::setw(9) << c.pid
            << std::setw(27) << (c.remoteIp + ":" + std::to_string(c.remotePort))
            << c.state;
        std::string s = row.str();
        TextOutA(hdc, 20, y, s.c_str(), (int)s.size());
        y += 18;
    }

    DeleteObject(hFontTitle);
    DeleteObject(hFontMono);
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_CREATE:
            SetTimer(hwnd, 1, 1000, NULL);
            UpdatePing();
            UpdateConnections();
            return 0;
        case WM_TIMER:
            if (wParam == 1) {
                UpdatePing();
                UpdateConnections();
                InvalidateRect(hwnd, NULL, FALSE);
            }
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            RECT rc;
            GetClientRect(hwnd, &rc);
            HDC memDC = CreateCompatibleDC(hdc);
            HBITMAP memBmp = CreateCompatibleBitmap(hdc, rc.right, rc.bottom);
            SelectObject(memDC, memBmp);
            DrawRadar(memDC, rc);
            BitBlt(hdc, 0, 0, rc.right, rc.bottom, memDC, 0, 0, SRCCOPY);
            DeleteObject(memBmp);
            DeleteDC(memDC);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_DESTROY:
            KillTimer(hwnd, 1);
            if (g_icmpHandle != INVALID_HANDLE_VALUE) IcmpCloseHandle(g_icmpHandle);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProc(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE, LPSTR, int nCmdShow) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    WNDCLASSEXA wc = { sizeof(wc) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.lpszClassName = "NetRadarClass";
    RegisterClassExA(&wc);

    HWND hwnd = CreateWindowExA(0, "NetRadarClass", "NetRadar — Disposable LAN & Latency Radar",
        WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 860, 620, NULL, NULL, hInstance, NULL);
    ShowWindow(hwnd, nCmdShow);

    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }
    WSACleanup();
    return 0;
}