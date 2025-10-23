/*******************************************************************************
 * ThreadCallStackAnalyzer - Analyseur Call Stacks Forensics
 *
 * Ayi NEDJIMI Consultants - Forensics & Security Suite
 * Série 3 : Outils Forensics Mémoire & Processus
 *
 * Description : Inspection call stacks threads pour détection shellcode,
 *               ROP chains, trampolines hooks
 *
 * Fonctionnalités :
 *   - Sélection processus cible et énumération threads
 *   - Walk call stack via StackWalk64 (dbghelp)
 *   - Détection adresses retour vers régions RWX (shellcode)
 *   - Détection ROP gadgets (séquences ret multiples)
 *   - Détection hooks (trampolines jmp vers modules externes)
 *   - Résolution symboles fonctions avec SymFromAddr
 *   - Export rapport CSV UTF-8 BOM
 *
 * Compilation : Voir go.bat
 ******************************************************************************/

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <commctrl.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <sstream>
#include <fstream>
#include <iomanip>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "dbghelp.lib")

// Constantes
#define WM_ANALYSIS_COMPLETE (WM_USER + 1)
#define IDC_LISTVIEW 1001
#define IDC_COMBO_PROCESS 1002
#define IDC_BTN_ANALYZE 1003
#define IDC_BTN_EXPORT 1004
#define IDC_STATUS 1005

// RAII Handle Wrapper
class AutoHandle {
    HANDLE h;
public:
    AutoHandle(HANDLE handle = INVALID_HANDLE_VALUE) : h(handle) {}
    ~AutoHandle() { if (h != INVALID_HANDLE_VALUE && h != NULL) CloseHandle(h); }
    operator HANDLE() const { return h; }
    HANDLE* operator&() { return &h; }
    HANDLE get() const { return h; }
    bool isValid() const { return h != INVALID_HANDLE_VALUE && h != NULL; }
};

// Structure Frame Info
struct FrameInfo {
    DWORD threadId;
    int frameNumber;
    DWORD64 returnAddress;
    std::wstring moduleName;
    std::wstring functionName;
    bool isSuspicious;
    std::wstring reason;
};

// Globales
HWND g_hListView = NULL;
HWND g_hComboProcess = NULL;
HWND g_hStatus = NULL;
std::vector<FrameInfo> g_frames;
std::mutex g_mutex;
std::wofstream g_logFile;
DWORD g_selectedPID = 0;

// Prototypes
LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
void InitListView(HWND hList);
void PopulateProcessList();
void Log(const std::wstring& message);
void AnalyzeThreads();
void ExportToCSV();
bool IsAddressInRWXRegion(HANDLE hProcess, DWORD64 address);
bool IsRopGadget(HANDLE hProcess, DWORD64 address);
bool IsHookTrampoline(HANDLE hProcess, DWORD64 address, const std::wstring& moduleName);
std::wstring GetModuleNameFromAddress(HANDLE hProcess, DWORD64 address);

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    // Initialiser log
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    std::wstring logPath = std::wstring(tempPath) + L"WinTools_ThreadCallStackAnalyzer_log.txt";
    g_logFile.open(logPath, std::ios::app);
    g_logFile.imbue(std::locale(g_logFile.getloc(), new std::codecvt_utf8<wchar_t>));

    Log(L"========== ThreadCallStackAnalyzer - Démarrage ==========");

    // Activer privilège SeDebugPrivilege
    HANDLE hToken;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &hToken)) {
        TOKEN_PRIVILEGES tp;
        LUID luid;
        LookupPrivilegeValueW(NULL, SE_DEBUG_NAME, &luid);
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(tp), NULL, NULL);
        CloseHandle(hToken);
    }

    // Initialiser Common Controls
    INITCOMMONCONTROLSEX icex = { sizeof(INITCOMMONCONTROLSEX), ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icex);

    // Classe de fenêtre
    WNDCLASSEXW wc = { sizeof(WNDCLASSEXW) };
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"ThreadCallStackAnalyzerClass";
    wc.hIcon = LoadIcon(NULL, IDI_INFORMATION);
    wc.hIconSm = LoadIcon(NULL, IDI_INFORMATION);

    if (!RegisterClassExW(&wc)) {
        MessageBoxW(NULL, L"Échec d'enregistrement de la classe!", L"Erreur", MB_ICONERROR);
        return 1;
    }

    // Créer fenêtre
    HWND hWnd = CreateWindowExW(
        WS_EX_APPWINDOW,
        wc.lpszClassName,
        L"Thread Call Stack Analyzer - Ayi NEDJIMI Consultants",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT, 1300, 700,
        NULL, NULL, hInstance, NULL
    );

    if (!hWnd) {
        MessageBoxW(NULL, L"Échec de création de fenêtre!", L"Erreur", MB_ICONERROR);
        return 1;
    }

    ShowWindow(hWnd, nCmdShow);
    UpdateWindow(hWnd);

    // Boucle de messages
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessage(&msg);
    }

    g_logFile.close();
    return (int)msg.wParam;
}

// Procédure de fenêtre
LRESULT CALLBACK WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    static HINSTANCE hInst;

    switch (msg) {
    case WM_CREATE: {
        hInst = ((LPCREATESTRUCT)lParam)->hInstance;

        // Combo box processus
        CreateWindowW(L"STATIC", L"Processus cible:",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            10, 15, 120, 20, hWnd, NULL, hInst, NULL);

        g_hComboProcess = CreateWindowW(L"COMBOBOX", L"",
            WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | WS_VSCROLL,
            140, 10, 400, 300, hWnd, (HMENU)IDC_COMBO_PROCESS, hInst, NULL);

        PopulateProcessList();

        // ListView
        g_hListView = CreateWindowExW(
            0, WC_LISTVIEWW, L"",
            WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_SINGLESEL | WS_BORDER,
            10, 50, 1260, 540,
            hWnd, (HMENU)IDC_LISTVIEW, hInst, NULL
        );
        InitListView(g_hListView);

        // Boutons
        CreateWindowW(L"BUTTON", L"Analyser Threads",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            560, 10, 180, 30, hWnd, (HMENU)IDC_BTN_ANALYZE, hInst, NULL);

        CreateWindowW(L"BUTTON", L"Exporter CSV",
            WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
            750, 10, 150, 30, hWnd, (HMENU)IDC_BTN_EXPORT, hInst, NULL);

        // Barre de statut
        g_hStatus = CreateWindowW(L"STATIC", L"Sélectionnez un processus et cliquez sur 'Analyser Threads'",
            WS_CHILD | WS_VISIBLE | SS_LEFT,
            10, 600, 1260, 20, hWnd, (HMENU)IDC_STATUS, hInst, NULL);

        return 0;
    }

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case IDC_BTN_ANALYZE: {
            int sel = ComboBox_GetCurSel(g_hComboProcess);
            if (sel == CB_ERR) {
                MessageBoxW(hWnd, L"Veuillez sélectionner un processus", L"Info", MB_ICONINFORMATION);
                break;
            }

            g_selectedPID = (DWORD)ComboBox_GetItemData(g_hComboProcess, sel);
            SetWindowTextW(g_hStatus, L"Analyse en cours...");
            std::thread(AnalyzeThreads).detach();
            break;
        }
        case IDC_BTN_EXPORT:
            ExportToCSV();
            break;
        }
        break;

    case WM_ANALYSIS_COMPLETE:
        SetWindowTextW(g_hStatus, L"Analyse terminée");
        break;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// Initialiser ListView
void InitListView(HWND hList) {
    ListView_SetExtendedListViewStyle(hList, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    LVCOLUMNW col = { LVCF_TEXT | LVCF_WIDTH };
    const wchar_t* headers[] = { L"Thread ID", L"Frame #", L"Adresse Retour", L"Module", L"Fonction", L"Suspect", L"Raison" };
    int widths[] = { 90, 70, 140, 200, 280, 80, 380 };

    for (int i = 0; i < 7; i++) {
        col.pszText = (LPWSTR)headers[i];
        col.cx = widths[i];
        ListView_InsertColumn(hList, i, &col);
    }
}

// Peupler liste processus
void PopulateProcessList() {
    ComboBox_ResetContent(g_hComboProcess);

    AutoHandle hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (!hSnapshot.isValid()) return;

    PROCESSENTRY32W pe = { sizeof(PROCESSENTRY32W) };
    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            if (pe.th32ProcessID == 0 || pe.th32ProcessID == 4) continue;

            std::wstringstream ss;
            ss << pe.szExeFile << L" (PID: " << pe.th32ProcessID << L")";

            int index = ComboBox_AddString(g_hComboProcess, ss.str().c_str());
            ComboBox_SetItemData(g_hComboProcess, index, pe.th32ProcessID);

        } while (Process32NextW(hSnapshot, &pe));
    }

    ComboBox_SetCurSel(g_hComboProcess, 0);
}

// Logging
void Log(const std::wstring& message) {
    SYSTEMTIME st;
    GetLocalTime(&st);

    std::wstringstream ss;
    ss << std::setfill(L'0')
       << std::setw(2) << st.wHour << L":"
       << std::setw(2) << st.wMinute << L":"
       << std::setw(2) << st.wSecond << L" - " << message << std::endl;

    if (g_logFile.is_open()) {
        g_logFile << ss.str();
        g_logFile.flush();
    }
}

// Analyser threads
void AnalyzeThreads() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_frames.clear();
    ListView_DeleteAllItems(g_hListView);

    Log(L"Début analyse PID " + std::to_wstring(g_selectedPID));

    // Ouvrir processus
    AutoHandle hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_SUSPEND_RESUME,
        FALSE, g_selectedPID
    );

    if (!hProcess.isValid()) {
        Log(L"ERREUR: Impossible d'ouvrir processus");
        MessageBoxW(GetParent(g_hListView), L"Échec d'ouverture du processus", L"Erreur", MB_ICONERROR);
        return;
    }

    // Initialiser symboles
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES);
    if (!SymInitialize(hProcess, NULL, TRUE)) {
        Log(L"AVERTISSEMENT: SymInitialize échoué");
    }

    // Énumérer threads
    AutoHandle hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (!hSnapshot.isValid()) {
        Log(L"ERREUR: CreateToolhelp32Snapshot échoué");
        return;
    }

    THREADENTRY32 te = { sizeof(THREADENTRY32) };
    if (Thread32First(hSnapshot, &te)) {
        do {
            if (te.th32OwnerProcessID != g_selectedPID) continue;

            // Ouvrir thread
            AutoHandle hThread = OpenThread(
                THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION | THREAD_SUSPEND_RESUME,
                FALSE, te.th32ThreadID
            );

            if (!hThread.isValid()) continue;

            // Suspendre thread
            SuspendThread(hThread);

            // Obtenir contexte
            CONTEXT context = {};
            context.ContextFlags = CONTEXT_FULL;
            if (GetThreadContext(hThread, &context)) {

                // Préparer STACKFRAME64
                STACKFRAME64 sf = {};
#ifdef _M_X64
                DWORD machineType = IMAGE_FILE_MACHINE_AMD64;
                sf.AddrPC.Offset = context.Rip;
                sf.AddrFrame.Offset = context.Rbp;
                sf.AddrStack.Offset = context.Rsp;
#else
                DWORD machineType = IMAGE_FILE_MACHINE_I386;
                sf.AddrPC.Offset = context.Eip;
                sf.AddrFrame.Offset = context.Ebp;
                sf.AddrStack.Offset = context.Esp;
#endif
                sf.AddrPC.Mode = AddrModeFlat;
                sf.AddrFrame.Mode = AddrModeFlat;
                sf.AddrStack.Mode = AddrModeFlat;

                // Walk stack
                int frameNum = 0;
                int consecutiveRets = 0;

                while (StackWalk64(machineType, hProcess, hThread, &sf,
                                   &context, NULL, SymFunctionTableAccess64,
                                   SymGetModuleBase64, NULL)) {

                    if (sf.AddrPC.Offset == 0) break;

                    FrameInfo frame;
                    frame.threadId = te.th32ThreadID;
                    frame.frameNumber = frameNum++;
                    frame.returnAddress = sf.AddrReturn.Offset;
                    frame.moduleName = GetModuleNameFromAddress(hProcess, sf.AddrPC.Offset);
                    frame.isSuspicious = false;

                    // Résoudre symbole fonction
                    DWORD64 displacement = 0;
                    char buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME * sizeof(TCHAR)];
                    PSYMBOL_INFO pSymbol = (PSYMBOL_INFO)buffer;
                    pSymbol->SizeOfStruct = sizeof(SYMBOL_INFO);
                    pSymbol->MaxNameLen = MAX_SYM_NAME;

                    if (SymFromAddr(hProcess, sf.AddrPC.Offset, &displacement, pSymbol)) {
                        frame.functionName = std::wstring(pSymbol->Name, pSymbol->Name + strlen(pSymbol->Name));
                    }
                    else {
                        frame.functionName = L"<unknown>";
                    }

                    // Détection 1 : Adresse retour vers région RWX
                    if (IsAddressInRWXRegion(hProcess, sf.AddrReturn.Offset)) {
                        frame.isSuspicious = true;
                        frame.reason = L"Adresse retour vers région RWX (shellcode possible)";
                        Log(L"Thread " + std::to_wstring(te.th32ThreadID) + L" frame " + std::to_wstring(frameNum) + L": RWX détecté");
                    }

                    // Détection 2 : ROP gadget
                    if (IsRopGadget(hProcess, sf.AddrPC.Offset)) {
                        consecutiveRets++;
                        if (consecutiveRets > 3) {
                            frame.isSuspicious = true;
                            frame.reason = L"ROP chain détecté (séquence ret multiples)";
                            Log(L"Thread " + std::to_wstring(te.th32ThreadID) + L": ROP chain détecté");
                        }
                    }
                    else {
                        consecutiveRets = 0;
                    }

                    // Détection 3 : Hook trampoline
                    if (IsHookTrampoline(hProcess, sf.AddrPC.Offset, frame.moduleName)) {
                        frame.isSuspicious = true;
                        frame.reason = L"Hook trampoline détecté (jmp vers module externe)";
                        Log(L"Thread " + std::to_wstring(te.th32ThreadID) + L" frame " + std::to_wstring(frameNum) + L": Hook détecté");
                    }

                    g_frames.push_back(frame);

                    if (frameNum > 100) break; // Limite sécurité
                }
            }

            // Reprendre thread
            ResumeThread(hThread);

        } while (Thread32Next(hSnapshot, &te));
    }

    // Cleanup symboles
    SymCleanup(hProcess);

    // Remplir ListView
    int index = 0;
    for (const auto& frame : g_frames) {
        LVITEMW item = { LVIF_TEXT };
        item.iItem = index++;

        std::wstring tidStr = std::to_wstring(frame.threadId);
        item.pszText = (LPWSTR)tidStr.c_str();
        ListView_InsertItem(g_hListView, &item);

        std::wstring frameStr = std::to_wstring(frame.frameNumber);
        ListView_SetItemText(g_hListView, item.iItem, 1, (LPWSTR)frameStr.c_str());

        std::wstringstream addrSS;
        addrSS << L"0x" << std::hex << std::uppercase << frame.returnAddress;
        std::wstring addrStr = addrSS.str();
        ListView_SetItemText(g_hListView, item.iItem, 2, (LPWSTR)addrStr.c_str());

        ListView_SetItemText(g_hListView, item.iItem, 3, (LPWSTR)frame.moduleName.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 4, (LPWSTR)frame.functionName.c_str());

        std::wstring suspStr = frame.isSuspicious ? L"OUI" : L"NON";
        ListView_SetItemText(g_hListView, item.iItem, 5, (LPWSTR)suspStr.c_str());
        ListView_SetItemText(g_hListView, item.iItem, 6, (LPWSTR)frame.reason.c_str());
    }

    Log(L"Analyse terminée: " + std::to_wstring(g_frames.size()) + L" frame(s) analysé(s)");
    PostMessage(GetParent(g_hListView), WM_ANALYSIS_COMPLETE, 0, 0);
}

// Vérifier si adresse dans région RWX
bool IsAddressInRWXRegion(HANDLE hProcess, DWORD64 address) {
    if (address == 0) return false;

    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQueryEx(hProcess, (LPCVOID)address, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        return (mbi.State == MEM_COMMIT) && (mbi.Protect & PAGE_EXECUTE_READWRITE);
    }

    return false;
}

// Vérifier si ROP gadget
bool IsRopGadget(HANDLE hProcess, DWORD64 address) {
    if (address == 0) return false;

    // Lire 4 bytes
    BYTE buffer[4];
    SIZE_T bytesRead;
    if (!ReadProcessMemory(hProcess, (LPCVOID)address, buffer, 4, &bytesRead)) {
        return false;
    }

    // Détecter opcodes ret : 0xC3 (ret), 0xC2 (ret imm16)
    if (buffer[0] == 0xC3 || buffer[0] == 0xC2) {
        return true;
    }

    // Détecter pop+ret : 0x58-0x5F (pop reg), suivi 0xC3
    if (buffer[0] >= 0x58 && buffer[0] <= 0x5F && buffer[1] == 0xC3) {
        return true;
    }

    return false;
}

// Vérifier si hook trampoline
bool IsHookTrampoline(HANDLE hProcess, DWORD64 address, const std::wstring& moduleName) {
    if (address == 0 || moduleName.empty()) return false;

    // Lire 5 bytes (jmp near = E9 xx xx xx xx)
    BYTE buffer[5];
    SIZE_T bytesRead;
    if (!ReadProcessMemory(hProcess, (LPCVOID)address, buffer, 5, &bytesRead)) {
        return false;
    }

    // Détecter jmp near (E9)
    if (buffer[0] == 0xE9) {
        // Calculer adresse cible
        DWORD offset = *(DWORD*)(buffer + 1);
        DWORD64 targetAddress = address + 5 + (INT)offset;

        // Vérifier si cible est dans un autre module
        std::wstring targetModule = GetModuleNameFromAddress(hProcess, targetAddress);
        if (!targetModule.empty() && targetModule != moduleName) {
            return true;
        }
    }

    return false;
}

// Obtenir nom module depuis adresse
std::wstring GetModuleNameFromAddress(HANDLE hProcess, DWORD64 address) {
    HMODULE hMods[1024];
    DWORD cbNeeded;

    if (EnumProcessModules(hProcess, hMods, sizeof(hMods), &cbNeeded)) {
        for (DWORD i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
            MODULEINFO mi;
            if (GetModuleInformation(hProcess, hMods[i], &mi, sizeof(mi))) {
                DWORD64 base = (DWORD64)mi.lpBaseOfDll;
                if (address >= base && address < base + mi.SizeOfImage) {
                    wchar_t modName[MAX_PATH];
                    if (GetModuleBaseNameW(hProcess, hMods[i], modName, MAX_PATH)) {
                        return modName;
                    }
                }
            }
        }
    }

    return L"<unknown>";
}

// Export CSV
void ExportToCSV() {
    wchar_t filename[MAX_PATH] = L"callstack_analysis.csv";

    OPENFILENAMEW ofn = { sizeof(OPENFILENAMEW) };
    ofn.hwndOwner = GetParent(g_hListView);
    ofn.lpstrFilter = L"CSV Files\0*.csv\0All Files\0*.*\0";
    ofn.lpstrFile = filename;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;

    if (!GetSaveFileNameW(&ofn)) return;

    std::wofstream csvFile(filename, std::ios::binary);

    // UTF-8 BOM
    const unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    csvFile.write((wchar_t*)bom, sizeof(bom));
    csvFile.imbue(std::locale(csvFile.getloc(), new std::codecvt_utf8<wchar_t, 0x10ffff, std::consume_header>));

    // En-têtes
    csvFile << L"ThreadID,Frame#,AdresseRetour,Module,Fonction,Suspect,Raison\n";

    // Données
    for (const auto& frame : g_frames) {
        csvFile << frame.threadId << L","
                << frame.frameNumber << L","
                << L"0x" << std::hex << std::uppercase << frame.returnAddress << L","
                << L"\"" << frame.moduleName << L"\","
                << L"\"" << frame.functionName << L"\","
                << (frame.isSuspicious ? L"OUI" : L"NON") << L","
                << L"\"" << frame.reason << L"\"\n";
    }

    csvFile.close();

    std::wstring msg = L"Export CSV terminé: " + std::wstring(filename);
    MessageBoxW(GetParent(g_hListView), msg.c_str(), L"Succès", MB_ICONINFORMATION);
    Log(msg);
}
