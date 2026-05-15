// ============================================================================
//  DLL Injector — ImGui + DirectX11
//  A modern, dark-themed DLL injector with process enumeration & injection.
// ============================================================================

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <d3d11.h>
#include <shobjidl.h>
#include <string>
#include <tchar.h>
#include <tlhelp32.h>
#include <vector>
#include <windows.h>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

#include "imgui/imgui.h"
#include "imgui/imgui_impl_dx11.h"
#include "imgui/imgui_impl_win32.h"

// ---- Forward declarations --------------------------------------------------
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd,
                                                             UINT msg,
                                                             WPARAM wParam,
                                                             LPARAM lParam);
static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);

// ---- DirectX globals -------------------------------------------------------
static ID3D11Device *g_pd3dDevice = nullptr;
static ID3D11DeviceContext *g_pd3dDeviceContext = nullptr;
static IDXGISwapChain *g_pSwapChain = nullptr;
static ID3D11RenderTargetView *g_mainRenderTargetView = nullptr;
static bool g_SwapChainOccluded = false;
static UINT g_ResizeWidth = 0, g_ResizeHeight = 0;

// ---- Helpers ---------------------------------------------------------------
static void CreateRenderTarget() {
  ID3D11Texture2D *pBackBuffer = nullptr;
  g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&pBackBuffer));
  if (pBackBuffer) {
    g_pd3dDevice->CreateRenderTargetView(pBackBuffer, nullptr,
                                         &g_mainRenderTargetView);
    pBackBuffer->Release();
  }
}

static void CleanupRenderTarget() {
  if (g_mainRenderTargetView) {
    g_mainRenderTargetView->Release();
    g_mainRenderTargetView = nullptr;
  }
}

static bool CreateDeviceD3D(HWND hWnd) {
  DXGI_SWAP_CHAIN_DESC sd{};
  sd.BufferCount = 2;
  sd.BufferDesc.Width = 0;
  sd.BufferDesc.Height = 0;
  sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
  sd.BufferDesc.RefreshRate.Numerator = 60;
  sd.BufferDesc.RefreshRate.Denominator = 1;
  sd.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
  sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
  sd.OutputWindow = hWnd;
  sd.SampleDesc.Count = 1;
  sd.SampleDesc.Quality = 0;
  sd.Windowed = TRUE;
  sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

  UINT createDeviceFlags = 0;
  D3D_FEATURE_LEVEL featureLevel;
  const D3D_FEATURE_LEVEL featureLevelArray[] = {D3D_FEATURE_LEVEL_11_0,
                                                 D3D_FEATURE_LEVEL_10_0};
  HRESULT hr = D3D11CreateDeviceAndSwapChain(
      nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, createDeviceFlags,
      featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain,
      &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
  if (hr == DXGI_ERROR_UNSUPPORTED)
    hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_WARP, nullptr, createDeviceFlags,
        featureLevelArray, 2, D3D11_SDK_VERSION, &sd, &g_pSwapChain,
        &g_pd3dDevice, &featureLevel, &g_pd3dDeviceContext);
  if (FAILED(hr))
    return false;

  CreateRenderTarget();
  return true;
}

static void CleanupDeviceD3D() {
  CleanupRenderTarget();
  if (g_pSwapChain) {
    g_pSwapChain->Release();
    g_pSwapChain = nullptr;
  }
  if (g_pd3dDeviceContext) {
    g_pd3dDeviceContext->Release();
    g_pd3dDeviceContext = nullptr;
  }
  if (g_pd3dDevice) {
    g_pd3dDevice->Release();
    g_pd3dDevice = nullptr;
  }
}

// ---- Process info ----------------------------------------------------------
struct ProcessInfo {
  DWORD pid;
  std::string name;
};

static std::vector<ProcessInfo> EnumerateProcesses() {
  std::vector<ProcessInfo> list;
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE)
    return list;

  PROCESSENTRY32W pe{};
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      char nameBuf[260]{};
      WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, nameBuf,
                          sizeof(nameBuf), nullptr, nullptr);
      list.push_back({pe.th32ProcessID, nameBuf});
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);

  std::sort(list.begin(), list.end(),
            [](const ProcessInfo &a, const ProcessInfo &b) {
              std::string la = a.name, lb = b.name;
              std::transform(la.begin(), la.end(), la.begin(), ::tolower);
              std::transform(lb.begin(), lb.end(), lb.begin(), ::tolower);
              return la < lb;
            });
  return list;
}

// ---- DLL Injection ---------------------------------------------------------
enum class InjectResult {
  Success,
  OpenProcessFail,
  AllocFail,
  WriteFail,
  ThreadFail
};

static InjectResult InjectDLL(DWORD pid, const char *dllPath) {
  HANDLE hProc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
  if (!hProc)
    return InjectResult::OpenProcessFail;

  size_t pathLen = strlen(dllPath) + 1;
  LPVOID remoteMem = VirtualAllocEx(hProc, nullptr, pathLen,
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (!remoteMem) {
    CloseHandle(hProc);
    return InjectResult::AllocFail;
  }

  if (!WriteProcessMemory(hProc, remoteMem, dllPath, pathLen, nullptr)) {
    VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProc);
    return InjectResult::WriteFail;
  }

  HANDLE hThread =
      CreateRemoteThread(hProc, nullptr, 0,
                         (LPTHREAD_START_ROUTINE)GetProcAddress(
                             GetModuleHandleA("kernel32.dll"), "LoadLibraryA"),
                         remoteMem, 0, nullptr);
  if (!hThread) {
    VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
    CloseHandle(hProc);
    return InjectResult::ThreadFail;
  }

  WaitForSingleObject(hThread, 5000);
  CloseHandle(hThread);
  VirtualFreeEx(hProc, remoteMem, 0, MEM_RELEASE);
  CloseHandle(hProc);
  return InjectResult::Success;
}

// ---- Status log ------------------------------------------------------------
struct LogEntry {
  std::string text;
  ImVec4 color;
};

static std::vector<LogEntry> g_log;

static void LogMessage(const std::string &msg,
                       const ImVec4 &col = ImVec4(0.7f, 0.7f, 0.7f, 1.0f)) {
  g_log.push_back({msg, col});
  if (g_log.size() > 200)
    g_log.erase(g_log.begin());
}

// ---- ImGui style -----------------------------------------------------------
static void ApplyPremiumStyle() {
  ImGuiStyle &style = ImGui::GetStyle();
  ImVec4 *colors = style.Colors;

  // Rounding
  style.WindowRounding = 8.0f;
  style.ChildRounding = 6.0f;
  style.FrameRounding = 5.0f;
  style.PopupRounding = 5.0f;
  style.ScrollbarRounding = 6.0f;
  style.GrabRounding = 4.0f;
  style.TabRounding = 5.0f;

  // Sizing
  style.WindowPadding = ImVec2(12, 12);
  style.FramePadding = ImVec2(8, 5);
  style.ItemSpacing = ImVec2(8, 6);
  style.ItemInnerSpacing = ImVec2(6, 4);
  style.ScrollbarSize = 12.0f;
  style.GrabMinSize = 8.0f;
  style.WindowBorderSize = 1.0f;
  style.ChildBorderSize = 1.0f;
  style.FrameBorderSize = 0.0f;

  // Colors — Deep dark with purple/blue accents
  ImVec4 bg = ImVec4(0.06f, 0.06f, 0.09f, 1.00f);
  ImVec4 bgChild = ImVec4(0.08f, 0.08f, 0.12f, 1.00f);
  ImVec4 bgPopup = ImVec4(0.10f, 0.10f, 0.14f, 1.00f);
  ImVec4 accent = ImVec4(0.45f, 0.28f, 0.90f, 1.00f); // Purple
  ImVec4 accentHov = ImVec4(0.55f, 0.38f, 1.00f, 1.00f);
  ImVec4 accentAct = ImVec4(0.35f, 0.20f, 0.75f, 1.00f);
  ImVec4 frame = ImVec4(0.12f, 0.12f, 0.18f, 1.00f);
  ImVec4 frameHov = ImVec4(0.16f, 0.16f, 0.24f, 1.00f);
  ImVec4 border = ImVec4(0.18f, 0.16f, 0.28f, 0.60f);
  ImVec4 textMain = ImVec4(0.92f, 0.90f, 0.96f, 1.00f);
  ImVec4 textDim = ImVec4(0.50f, 0.48f, 0.58f, 1.00f);

  colors[ImGuiCol_WindowBg] = bg;
  colors[ImGuiCol_ChildBg] = bgChild;
  colors[ImGuiCol_PopupBg] = bgPopup;
  colors[ImGuiCol_Border] = border;
  colors[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);

  colors[ImGuiCol_FrameBg] = frame;
  colors[ImGuiCol_FrameBgHovered] = frameHov;
  colors[ImGuiCol_FrameBgActive] = ImVec4(0.20f, 0.18f, 0.30f, 1.0f);

  colors[ImGuiCol_TitleBg] = ImVec4(0.05f, 0.05f, 0.07f, 1.0f);
  colors[ImGuiCol_TitleBgActive] = ImVec4(0.08f, 0.06f, 0.14f, 1.0f);
  colors[ImGuiCol_TitleBgCollapsed] = ImVec4(0.04f, 0.04f, 0.06f, 1.0f);

  colors[ImGuiCol_ScrollbarBg] = ImVec4(0.05f, 0.05f, 0.08f, 0.6f);
  colors[ImGuiCol_ScrollbarGrab] = ImVec4(0.25f, 0.22f, 0.38f, 1.0f);
  colors[ImGuiCol_ScrollbarGrabHovered] = accentHov;
  colors[ImGuiCol_ScrollbarGrabActive] = accent;

  colors[ImGuiCol_CheckMark] = accent;
  colors[ImGuiCol_SliderGrab] = accent;
  colors[ImGuiCol_SliderGrabActive] = accentHov;

  colors[ImGuiCol_Button] = accent;
  colors[ImGuiCol_ButtonHovered] = accentHov;
  colors[ImGuiCol_ButtonActive] = accentAct;

  colors[ImGuiCol_Header] = ImVec4(0.18f, 0.14f, 0.32f, 0.60f);
  colors[ImGuiCol_HeaderHovered] = ImVec4(0.25f, 0.20f, 0.42f, 0.80f);
  colors[ImGuiCol_HeaderActive] = accent;

  colors[ImGuiCol_Separator] = border;
  colors[ImGuiCol_SeparatorHovered] = accentHov;
  colors[ImGuiCol_SeparatorActive] = accent;

  colors[ImGuiCol_ResizeGrip] = ImVec4(0.25f, 0.20f, 0.42f, 0.40f);
  colors[ImGuiCol_ResizeGripHovered] = accentHov;
  colors[ImGuiCol_ResizeGripActive] = accent;

  colors[ImGuiCol_Tab] = ImVec4(0.12f, 0.10f, 0.20f, 1.0f);
  colors[ImGuiCol_TabHovered] = accentHov;
  colors[ImGuiCol_TabSelected] = accent;
  colors[ImGuiCol_TabDimmed] = ImVec4(0.08f, 0.08f, 0.12f, 1.0f);
  colors[ImGuiCol_TabDimmedSelected] = ImVec4(0.20f, 0.16f, 0.35f, 1.0f);

  colors[ImGuiCol_Text] = textMain;
  colors[ImGuiCol_TextDisabled] = textDim;

  colors[ImGuiCol_TableHeaderBg] = ImVec4(0.10f, 0.10f, 0.16f, 1.0f);
  colors[ImGuiCol_TableBorderStrong] = border;
  colors[ImGuiCol_TableBorderLight] = ImVec4(0.14f, 0.12f, 0.22f, 0.40f);
  colors[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
  colors[ImGuiCol_TableRowBgAlt] = ImVec4(1, 1, 1, 0.02f);
}

// ---- WndProc ---------------------------------------------------------------
static bool g_dragging = false;
static POINT g_dragStart{};

static LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam,
                                LPARAM lParam) {
  if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam))
    return true;

  switch (msg) {
  case WM_SIZE:
    if (wParam == SIZE_MINIMIZED)
      return 0;
    g_ResizeWidth = (UINT)LOWORD(lParam);
    g_ResizeHeight = (UINT)HIWORD(lParam);
    return 0;
  case WM_SYSCOMMAND:
    if ((wParam & 0xfff0) == SC_KEYMENU)
      return 0;
    break;
  case WM_DESTROY:
    PostQuitMessage(0);
    return 0;
  case WM_LBUTTONDOWN: {
    // Allow dragging window from title area (top 38 px)
    POINT pt = {LOWORD(lParam), HIWORD(lParam)};
    if (pt.y < 38) {
      g_dragging = true;
      g_dragStart = pt;
      SetCapture(hWnd);
    }
    return 0;
  }
  case WM_MOUSEMOVE:
    if (g_dragging) {
      POINT cursor;
      GetCursorPos(&cursor);
      RECT rc;
      GetWindowRect(hWnd, &rc);
      SetWindowPos(hWnd, nullptr, cursor.x - g_dragStart.x,
                   cursor.y - g_dragStart.y, 0, 0, SWP_NOSIZE | SWP_NOZORDER);
    }
    return 0;
  case WM_LBUTTONUP:
    if (g_dragging) {
      g_dragging = false;
      ReleaseCapture();
    }
    return 0;
  }
  return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ---- Entry point -----------------------------------------------------------
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int) {
  // Register window class
  WNDCLASSEXW wc{};
  wc.cbSize = sizeof(wc);
  wc.style = CS_CLASSDC;
  wc.lpfnWndProc = WndProc;
  wc.hInstance = hInstance;
  wc.lpszClassName = L"InjectorClass";
  wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
  RegisterClassExW(&wc);

  // Create a borderless, centered window
  int screenW = GetSystemMetrics(SM_CXSCREEN);
  int screenH = GetSystemMetrics(SM_CYSCREEN);
  int winW = 680, winH = 560;
  HWND hwnd = CreateWindowExW(WS_EX_APPWINDOW, wc.lpszClassName, L"Injector",
                              WS_POPUP | WS_VISIBLE, (screenW - winW) / 2,
                              (screenH - winH) / 2, winW, winH, nullptr,
                              nullptr, hInstance, nullptr);

  if (!CreateDeviceD3D(hwnd)) {
    CleanupDeviceD3D();
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 1;
  }

  // Show the window
  ShowWindow(hwnd, SW_SHOWDEFAULT);
  UpdateWindow(hwnd);

  // ImGui init
  IMGUI_CHECKVERSION();
  ImGui::CreateContext();
  ImGuiIO &io = ImGui::GetIO();
  io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
  io.IniFilename = nullptr; // No ini file

  // Load a nicer font (Segoe UI from system)
  io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\segoeui.ttf", 16.0f);

  ApplyPremiumStyle();

  ImGui_ImplWin32_Init(hwnd);
  ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext);

  // ---- App state ---------------------------------------------------------
  std::vector<ProcessInfo> processes = EnumerateProcesses();
  int selectedProc = -1;
  char searchBuf[128] = "";
  char dllPath[MAX_PATH] = "";
  auto lastRefresh = std::chrono::steady_clock::now();

  LogMessage("Injector ready. Select a process and DLL to inject.",
             ImVec4(0.45f, 0.28f, 0.90f, 1.0f));

  // ---- Main loop ---------------------------------------------------------
  bool running = true;
  while (running) {
    MSG msg;
    while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
      TranslateMessage(&msg);
      DispatchMessageW(&msg);
      if (msg.message == WM_QUIT)
        running = false;
    }
    if (!running)
      break;

    // Handle swap chain occluded
    if (g_SwapChainOccluded) {
      if (g_pSwapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
        Sleep(10);
        continue;
      }
      g_SwapChainOccluded = false;
    }

    // Handle resize
    if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
      CleanupRenderTarget();
      g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight,
                                  DXGI_FORMAT_UNKNOWN, 0);
      g_ResizeWidth = g_ResizeHeight = 0;
      CreateRenderTarget();
    }

    // Auto-refresh process list every 3 seconds
    auto now = std::chrono::steady_clock::now();
    if (std::chrono::duration_cast<std::chrono::seconds>(now - lastRefresh)
            .count() >= 3) {
      processes = EnumerateProcesses();
      lastRefresh = now;
    }

    // New frame
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    ImGui::NewFrame();

    // Full-window ImGui panel
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(io.DisplaySize);
    ImGui::Begin("##Main", nullptr,
                 ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                     ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse |
                     ImGuiWindowFlags_NoBringToFrontOnFocus |
                     ImGuiWindowFlags_NoScrollbar);

    // ===== Custom title bar =====
    {
      ImVec2 pos = ImGui::GetCursorScreenPos();
      ImDrawList *draw = ImGui::GetWindowDrawList();

      // Gradient title bar background
      ImU32 colLeft = IM_COL32(60, 30, 140, 255);
      ImU32 colRight = IM_COL32(30, 20, 80, 255);
      draw->AddRectFilledMultiColor(
          ImVec2(pos.x - 12, pos.y - 12),
          ImVec2(pos.x + io.DisplaySize.x, pos.y + 26), colLeft, colRight,
          colRight, colLeft);

      // Title text
      ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1.0f, 1.0f, 1.0f, 1.0f));
      ImGui::SetCursorPosX(16);
      ImGui::SetCursorPosY(6);

      // Glow icon
      draw->AddCircleFilled(ImVec2(pos.x + 6, pos.y + 6), 5.0f,
                            IM_COL32(120, 80, 220, 255));
      draw->AddCircleFilled(ImVec2(pos.x + 6, pos.y + 6), 3.0f,
                            IM_COL32(180, 140, 255, 255));

      ImGui::SetCursorPosX(28);
      ImGui::Text("INJECTOR");
      ImGui::PopStyleColor();

      // Close button
      float btnX = io.DisplaySize.x - 38;
      ImGui::SetCursorPos(ImVec2(btnX, 2));
      ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
      ImGui::PushStyleColor(ImGuiCol_ButtonHovered,
                            ImVec4(0.8f, 0.2f, 0.2f, 0.8f));
      ImGui::PushStyleColor(ImGuiCol_ButtonActive,
                            ImVec4(0.9f, 0.1f, 0.1f, 1.0f));
      if (ImGui::Button("X", ImVec2(26, 22)))
        running = false;
      ImGui::PopStyleColor(3);

      // Minimize button
      ImGui::SetCursorPos(ImVec2(btnX - 30, 2));
      ImGui::PushStyleColor(ImGuiCol_Button, ImVec4(0, 0, 0, 0));
      ImGui::PushStyleColor(ImGuiCol_ButtonHovered,
                            ImVec4(0.4f, 0.4f, 0.5f, 0.5f));
      ImGui::PushStyleColor(ImGuiCol_ButtonActive,
                            ImVec4(0.3f, 0.3f, 0.4f, 0.8f));
      if (ImGui::Button("_", ImVec2(26, 22)))
        ShowWindow(hwnd, SW_MINIMIZE);
      ImGui::PopStyleColor(3);
    }

    ImGui::SetCursorPosY(42);
    ImGui::Separator();
    ImGui::Spacing();

    // ===== Process list section =====
    ImGui::TextColored(ImVec4(0.55f, 0.38f, 1.0f, 1.0f), "PROCESSES");
    ImGui::SameLine(0, 12);

    // Search bar
    ImGui::PushItemWidth(220);
    ImGui::InputTextWithHint("##search", "Search process...", searchBuf,
                             sizeof(searchBuf));
    ImGui::PopItemWidth();

    ImGui::SameLine();
    if (ImGui::Button("Refresh")) {
      processes = EnumerateProcesses();
      lastRefresh = std::chrono::steady_clock::now();
      LogMessage("Process list refreshed.", ImVec4(0.4f, 0.7f, 0.4f, 1.0f));
    }

    ImGui::Spacing();

    // Process list in a child region
    float listHeight = io.DisplaySize.y - 310;
    ImGui::BeginChild("##proclist", ImVec2(-1, listHeight),
                      ImGuiChildFlags_Borders);
    {
      // Column headers
      ImGui::Columns(2, "##procCols", false);
      ImGui::SetColumnWidth(0, 420);
      ImGui::TextColored(ImVec4(0.5f, 0.48f, 0.58f, 1.0f), "  Process Name");
      ImGui::NextColumn();
      ImGui::TextColored(ImVec4(0.5f, 0.48f, 0.58f, 1.0f), "PID");
      ImGui::NextColumn();
      ImGui::Separator();

      std::string searchStr(searchBuf);
      std::transform(searchStr.begin(), searchStr.end(), searchStr.begin(),
                     ::tolower);

      for (int i = 0; i < (int)processes.size(); i++) {
        const auto &proc = processes[i];

        // Filter
        if (!searchStr.empty()) {
          std::string lower = proc.name;
          std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
          if (lower.find(searchStr) == std::string::npos)
            continue;
        }

        bool isSelected = (selectedProc == i);
        char label[320];
        snprintf(label, sizeof(label), "  %s##%d", proc.name.c_str(), i);

        if (ImGui::Selectable(label, isSelected,
                              ImGuiSelectableFlags_SpanAllColumns))
          selectedProc = i;

        if (isSelected)
          ImGui::SetItemDefaultFocus();

        ImGui::NextColumn();

        ImGui::TextColored(ImVec4(0.5f, 0.48f, 0.58f, 1.0f), "%lu", proc.pid);
        ImGui::NextColumn();
      }
      ImGui::Columns(1);
    }
    ImGui::EndChild();

    ImGui::Spacing();
    ImGui::Separator();
    ImGui::Spacing();

    // ===== DLL Selection =====
    ImGui::TextColored(ImVec4(0.55f, 0.38f, 1.0f, 1.0f), "DLL FILE");
    ImGui::Spacing();

    ImGui::PushItemWidth(-110);
    ImGui::InputText("##dllpath", dllPath, sizeof(dllPath),
                     ImGuiInputTextFlags_ReadOnly);
    ImGui::PopItemWidth();

    ImGui::SameLine();
    if (ImGui::Button("Browse", ImVec2(90, 0))) {
      CoInitializeEx(nullptr,
                     COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
      IFileOpenDialog *pFileOpen = nullptr;
      HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL,
                                    IID_IFileOpenDialog, (void **)&pFileOpen);
      if (SUCCEEDED(hr)) {
        COMDLG_FILTERSPEC filter[] = {{L"DLL Files", L"*.dll"},
                                      {L"All Files", L"*.*"}};
        pFileOpen->SetFileTypes(2, filter);
        pFileOpen->SetDefaultExtension(L"dll");
        hr = pFileOpen->Show(hwnd);
        if (SUCCEEDED(hr)) {
          IShellItem *pItem = nullptr;
          hr = pFileOpen->GetResult(&pItem);
          if (SUCCEEDED(hr)) {
            PWSTR pszFilePath = nullptr;
            hr = pItem->GetDisplayName(SIGDN_FILESYSPATH, &pszFilePath);
            if (SUCCEEDED(hr)) {
              WideCharToMultiByte(CP_UTF8, 0, pszFilePath, -1, dllPath,
                                  sizeof(dllPath), nullptr, nullptr);
              CoTaskMemFree(pszFilePath);
              LogMessage(std::string("Selected DLL: ") + dllPath,
                         ImVec4(0.4f, 0.7f, 0.4f, 1.0f));
            }
            pItem->Release();
          }
        }
        pFileOpen->Release();
      }
      CoUninitialize();
    }

    ImGui::Spacing();

    // ===== Inject button =====
    {
      bool canInject =
          (selectedProc >= 0 && selectedProc < (int)processes.size() &&
           dllPath[0] != '\0');

      if (!canInject) {
        ImGui::PushStyleVar(ImGuiStyleVar_Alpha, 0.5f);
        ImGui::Button("INJECT", ImVec2(-1, 36));
        ImGui::PopStyleVar();
      } else {
        // Pulsing glow effect on inject button
        float t = (float)ImGui::GetTime();
        float pulse = 0.5f + 0.5f * sinf(t * 3.0f);
        ImVec4 btnCol = ImVec4(0.35f + 0.15f * pulse, 0.18f + 0.10f * pulse,
                               0.75f + 0.20f * pulse, 1.0f);
        ImGui::PushStyleColor(ImGuiCol_Button, btnCol);
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered,
                              ImVec4(0.60f, 0.40f, 1.0f, 1.0f));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive,
                              ImVec4(0.30f, 0.15f, 0.65f, 1.0f));

        if (ImGui::Button("INJECT", ImVec2(-1, 36))) {
          const auto &proc = processes[selectedProc];
          LogMessage("Injecting into " + proc.name + " (PID " +
                         std::to_string(proc.pid) + ")...",
                     ImVec4(0.9f, 0.85f, 0.4f, 1.0f));

          InjectResult res = InjectDLL(proc.pid, dllPath);
          switch (res) {
          case InjectResult::Success:
            LogMessage("Successfully injected!",
                       ImVec4(0.3f, 0.9f, 0.4f, 1.0f));
            break;
          case InjectResult::OpenProcessFail:
            LogMessage(
                "Failed: Could not open process. Try running as Administrator.",
                ImVec4(0.9f, 0.3f, 0.3f, 1.0f));
            break;
          case InjectResult::AllocFail:
            LogMessage("Failed: Could not allocate memory in target process.",
                       ImVec4(0.9f, 0.3f, 0.3f, 1.0f));
            break;
          case InjectResult::WriteFail:
            LogMessage("Failed: Could not write DLL path to target process.",
                       ImVec4(0.9f, 0.3f, 0.3f, 1.0f));
            break;
          case InjectResult::ThreadFail:
            LogMessage("Failed: Could not create remote thread.",
                       ImVec4(0.9f, 0.3f, 0.3f, 1.0f));
            break;
          }
        }
        ImGui::PopStyleColor(3);
      }
    }

    ImGui::Spacing();

    // ===== Status log =====
    ImGui::TextColored(ImVec4(0.55f, 0.38f, 1.0f, 1.0f), "LOG");
    ImGui::BeginChild("##log", ImVec2(-1, 80), ImGuiChildFlags_Borders);
    for (auto &entry : g_log)
      ImGui::TextColored(entry.color, "%s", entry.text.c_str());
    if (ImGui::GetScrollY() >= ImGui::GetScrollMaxY())
      ImGui::SetScrollHereY(1.0f);
    ImGui::EndChild();

    ImGui::End(); // ##Main

    // Render
    ImGui::Render();
    const float clear[4] = {0.06f, 0.06f, 0.09f, 1.0f};
    g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView,
                                            nullptr);
    g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, clear);
    ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());

    HRESULT hr = g_pSwapChain->Present(1, 0);
    g_SwapChainOccluded = (hr == DXGI_STATUS_OCCLUDED);
  }

  // Cleanup
  ImGui_ImplDX11_Shutdown();
  ImGui_ImplWin32_Shutdown();
  ImGui::DestroyContext();
  CleanupDeviceD3D();
  DestroyWindow(hwnd);
  UnregisterClassW(wc.lpszClassName, wc.hInstance);

  return 0;
}
