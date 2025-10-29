# 🚀 ThreadCallStackAnalyzer


**Analyseur Forensics de Call Stacks Threads**
*Ayi NEDJIMI Consultants - WinToolsSuite Série 3*

---

## Vue d'ensemble

**ThreadCallStackAnalyzer** est un outil forensics avancé pour l'inspection des call stacks de threads en temps réel. Il détecte les anomalies indicatrices de compromission :

- **Shellcode execution** : Adresses retour pointant vers régions RWX
- **ROP chains** : Séquences d'instructions `ret` pour exploitation
- **API hooks** : Trampolines de détournement d'appels système

L'outil utilise `StackWalk64` (dbghelp.dll) pour parcourir la chaîne d'appels de chaque thread et applique des heuristiques forensics pour identifier les comportements malveillants.

- --


## ✨ Fonctionnalités

### 1. Walk Call Stack avec StackWalk64

**Principe** : Chaque thread maintient une pile (stack) contenant les frames d'appels de fonctions. Chaque frame stocke :
- **Adresse de retour** : Où reprendre l'exécution après return
- **Base Pointer (EBP/RBP)** : Pointeur vers frame précédente
- **Stack Pointer (ESP/RSP)** : Sommet de la pile

**Méthode d'analyse** :
```cpp
1. SuspendThread(hThread)          // Figer état
2. GetThreadContext(&context)       // Capturer registres (EIP/RIP, ESP/RSP, EBP/RBP)
3. StackWalk64(...)                 // Parcourir frames chaînées
4. ResumeThread(hThread)            // Reprendre exécution
```

**Structure STACKFRAME64** :
```cpp
STACKFRAME64 sf;
sf.AddrPC.Offset = context.Rip;      // Instruction Pointer actuelle
sf.AddrFrame.Offset = context.Rbp;   // Frame Pointer
sf.AddrStack.Offset = context.Rsp;   // Stack Pointer

while (StackWalk64(IMAGE_FILE_MACHINE_AMD64, hProcess, hThread, &sf, ...)) {
    // sf.AddrReturn.Offset = adresse de retour de cette frame
    // Analyse heuristique...
}
```

**Résolution symboles** :
- `SymInitialize()` : Charger symboles de debug (PDB)
- `SymFromAddr()` : Résoudre adresse → nom fonction
- `SymGetModuleBase64()` : Identifier module (DLL/EXE)

- --

### 2. Détection Shellcode (Adresses Retour RWX)

**Principe** : Les shellcodes sont généralement injectés dans des régions mémoire avec permissions `PAGE_EXECUTE_READWRITE` (RWX). Si un thread exécute du code dans une région RWX et que son adresse de retour pointe également vers RWX, c'est hautement suspect.

**Algorithme de détection** :
```cpp
bool IsAddressInRWXRegion(HANDLE hProcess, DWORD64 returnAddress) {
    MEMORY_BASIC_INFORMATION mbi;
    VirtualQueryEx(hProcess, (LPCVOID)returnAddress, &mbi, sizeof(mbi));

    return (mbi.State == MEM_COMMIT) &&
           (mbi.Protect & PAGE_EXECUTE_READWRITE);
}
```

**Indicateurs forensics** :
- Frame avec `AddrReturn` dans région RWX
- Souvent accompagné de module `<unknown>` (pas de DLL légitime)
- Fonction résolue : `<unknown>` (pas de symboles)

**Cas d'usage** :
```
Scénario : Injection Meterpreter via reflective DLL
- Exploit crée région RWX de 200KB
- Écrit payload Meterpreter
- CreateRemoteThread() démarre exécution
- ThreadCallStackAnalyzer détecte :
  - Frame #0: AddrReturn 0x00A50000 (région RWX)
  - Module: <unknown>
  - Alerte: "Adresse retour vers région RWX (shellcode possible)"
```

- --

### 3. Détection ROP Chains (Return-Oriented Programming)

**Principe** : Les ROP chains exploitent des "gadgets" (courtes séquences d'instructions se terminant par `ret`) pour construire un payload sans shellcode traditionnel. Une frame normale contient 1-2 `ret` au maximum. Une séquence de >3 `ret` consécutifs indique un ROP chain.

**Algorithme de détection** :
```cpp
bool IsRopGadget(HANDLE hProcess, DWORD64 address) {
    BYTE buffer[4];
    ReadProcessMemory(hProcess, (LPCVOID)address, buffer, 4, ...);

    // Détecter opcodes ret
    if (buffer[0] == 0xC3)                          // ret
        return true;
    if (buffer[0] == 0xC2)                          // ret imm16
        return true;
    if (buffer[0] >= 0x58 && buffer[0] <= 0x5F &&  // pop reg
        buffer[1] == 0xC3)                          // + ret
        return true;

    return false;
}
```

**Pattern ROP classique** :
```
Frame #0: 0x77A12340  ntdll.dll!RtlAllocateHeap+0x1234  → pop rax; ret
Frame #1: 0x77A56789  kernel32.dll!WriteFile+0x5678     → pop rcx; ret
Frame #2: 0x77B98765  kernelbase.dll!CreateFile+0x876   → xchg eax,esp; ret
Frame #3: 0x77C11111  msvcrt.dll!_memcpy+0x11           → ret
```

**Indicateurs forensics** :
- Séquence de 4+ frames avec opcodes `ret` consécutifs
- Adresses décalées (offsets suspects dans fonctions)
- Modules légitimes mais fonctions fragmentées

**Cas d'usage** :
```
Scénario : Exploitation DEP Bypass avec ROP
- Exploit vulnérabilité buffer overflow
- DEP empêche exécution stack
- Attaquant construit ROP chain avec gadgets ntdll.dll
- ThreadCallStackAnalyzer détecte :
  - 8 frames consécutives avec opcodes ret
  - Alerte: "ROP chain détecté (séquence ret multiples)"
```

- --

### 4. Détection API Hooks (Trampolines)

**Principe** : Les rootkits et EDRs hookent les APIs en insérant un `jmp` au début de la fonction cible pour rediriger vers leur code (trampoline). Si un `jmp` pointe vers un module différent, c'est un hook.

**Algorithme de détection** :
```cpp
bool IsHookTrampoline(HANDLE hProcess, DWORD64 address, std::wstring moduleName) {
    BYTE buffer[5];
    ReadProcessMemory(hProcess, (LPCVOID)address, buffer, 5, ...);

    // Détecter jmp near (E9 xx xx xx xx)
    if (buffer[0] == 0xE9) {
        DWORD offset = *(DWORD*)(buffer + 1);
        DWORD64 targetAddress = address + 5 + offset;

        // Vérifier si cible est dans un autre module
        std::wstring targetModule = GetModuleNameFromAddress(hProcess, targetAddress);
        if (targetModule != moduleName) {
            return true;  // Hook détecté!
        }
    }
    return false;
}
```

**Pattern hook classique** :
```
ntdll.dll!NtCreateFile:
77A12340  E9 12 34 56 78    jmp 0x12345678  ← Hook trampoline
77A12345  ...               (code original écrasé)

→ Cible : avast_hooks.dll!NtCreateFile_Hook
```

**Indicateurs forensics** :
- Opcode `0xE9` (jmp near) en début de fonction
- Adresse cible dans module différent (ex: ntdll → av_hook.dll)
- Détection frame : Module="ntdll.dll", mais PC pointe vers "av_hook.dll"

**Cas d'usage** :
```
Scénario : Rootkit hookant SSDT (System Service Dispatch Table)
- Rootkit patch NtReadFile dans ntdll.dll
- Insère jmp vers rootkit.sys!HookedNtReadFile
- ThreadCallStackAnalyzer détecte :
  - Frame #2: ntdll.dll!NtReadFile
  - Opcode: E9 (jmp)
  - Cible: rootkit.sys (module externe)
  - Alerte: "Hook trampoline détecté (jmp vers module externe)"
```

- --


## Architecture Technique

### Structure `FrameInfo`

```cpp
struct FrameInfo {
    DWORD threadId;              // Thread ID
    int frameNumber;             // Position dans stack (0 = top)
    DWORD64 returnAddress;       // Adresse de retour de cette frame
    std::wstring moduleName;     // DLL/EXE propriétaire de PC
    std::wstring functionName;   // Nom fonction (résolu via symboles)
    bool isSuspicious;           // Flag détection heuristique
    std::wstring reason;         // Raison suspicion
};
```

### Flow d'Analyse

```
1. Sélection processus cible (ComboBox)
   ↓
2. CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)
   ↓
3. Filtrer threads du processus cible
   ↓
4. Pour chaque thread :
   - OpenThread(THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME)
   - SuspendThread()
   - GetThreadContext(&context)
   ↓
5. Walk stack avec StackWalk64 :
   - Pour chaque frame :
     * SymFromAddr() → Résoudre fonction
     * IsAddressInRWXRegion(AddrReturn) → Shellcode ?
     * IsRopGadget(AddrPC) → ROP chain ?
     * IsHookTrampoline(AddrPC) → Hook API ?
   ↓
6. ResumeThread()
   ↓
7. Affichage ListView + Export CSV
```

### APIs Windows Utilisées

| API | Bibliothèque | Usage |
|-----|--------------|-------|
| `CreateToolhelp32Snapshot` | kernel32.lib | Énumérer threads |
| `Thread32First/Next` | kernel32.lib | Parcourir threads |
| `OpenThread` | kernel32.lib | Obtenir handle thread |
| `SuspendThread` | kernel32.lib | Figer thread |
| `GetThreadContext` | kernel32.lib | Capturer registres CPU |
| `StackWalk64` | dbghelp.lib | Parcourir call stack |
| `SymInitialize` | dbghelp.lib | Charger symboles debug |
| `SymFromAddr` | dbghelp.lib | Résoudre adresse → fonction |
| `VirtualQueryEx` | kernel32.lib | Interroger protection mémoire |
| `ReadProcessMemory` | kernel32.lib | Lire opcodes |
| `ResumeThread` | kernel32.lib | Reprendre exécution |

### Privilèges Requis

- **SeDebugPrivilege** : Requis pour `THREAD_GET_CONTEXT` sur threads système
- **Exécution Administrateur** : Obligatoire pour suspendre threads

- --


## 🚀 Utilisation

### Compilation

```batch
go.bat
```

**Prérequis** :
- Visual Studio 2019+ avec MSVC
- Windows SDK (dbghelp.lib)

### Interface Graphique

1. **Sélectionner processus** : ComboBox liste tous processus actifs
2. **Analyser Threads** : Lance walk call stack (peut prendre 5-15s)
3. **Exporter CSV** : Génère rapport forensics UTF-8 BOM

### ListView Colonnes

| Colonne | Description | Exemple |
|---------|-------------|---------|
| Thread ID | Identifiant thread | 4567 |
| Frame # | Position dans stack | 5 |
| Adresse Retour | Où reprendre exécution | 0x77A12340 |
| Module | DLL/EXE | ntdll.dll |
| Fonction | Nom symbolique | NtCreateFile |
| Suspect | Flag OUI/NON | OUI |
| Raison | Explication détection | Adresse retour vers région RWX |

- --


## Interprétation des Résultats

### Shellcode Détecté (Adresse Retour RWX)

```
Thread ID: 4567
Frame #: 2
Adresse Retour: 0x00A50000
Module: <unknown>
Fonction: <unknown>
Suspect: OUI
Raison: Adresse retour vers région RWX (shellcode possible)
```

**Actions Forensics** :
1. Dumper région RWX complète :
   ```cpp
   procdump -ma <PID> malware.dmp
   ```
2. Extraire région avec volatility :
   ```bash
   vol.py -f malware.dmp windows.memmap --pid <PID> --dump
   ```
3. Analyser shellcode avec scdbg :
   ```bash
   scdbg.exe /f shellcode.bin /s -1
   ```
4. Rechercher signatures YARA malware connus

### ROP Chain Détecté

```
Thread ID: 4567
Frame #: 8-15 (séquence)
Suspect: OUI
Raison: ROP chain détecté (séquence ret multiples)
```

**Actions Forensics** :
1. Identifier gadgets utilisés :
   - Noter toutes adresses retour de la séquence
   - Désassembler chaque gadget avec x64dbg
2. Reconstruire payload ROP :
   ```python
   # Exemple avec ropper
   ropper --file ntdll.dll --search "pop rax; ret"
   ```
3. Analyser objectif (DEP bypass ? ASLR defeat ?)
4. Corrélation avec CVE connus (ex: MS17-010 EternalBlue)

### Hook API Détecté

```
Thread ID: 1234
Frame #: 3
Adresse Retour: 0x77A12340
Module: ntdll.dll
Fonction: NtCreateFile
Suspect: OUI
Raison: Hook trampoline détecté (jmp vers module externe)
```

**Actions Forensics** :
1. Identifier module destination du hook :
   - Lire 5 bytes à adresse fonction
   - Calculer adresse cible : `target = PC + 5 + offset`
2. Analyser module hookant :
   ```powershell
   Get-Process | Select-Object ProcessName,Modules
   ```
3. Distinguer hook légitime (EDR/AV) vs malveillant :
   - Légitime : Module signé (Symantec, CrowdStrike, etc.)
   - Malveillant : Module non signé, nom suspect
4. Dumper module hookant pour analyse

- --


## Export CSV Forensics

Format généré :

```csv
ThreadID,Frame#,AdresseRetour,Module,Fonction,Suspect,Raison
4567,0,0x77A12340,ntdll.dll,NtCreateFile,NON,""
4567,1,0x77B45678,kernel32.dll,CreateFileW,NON,""
4567,2,0x00A50000,<unknown>,<unknown>,OUI,"Adresse retour vers région RWX (shellcode possible)"
4567,3,0x77C78901,kernelbase.dll,GetProcAddress,NON,""
```

**Intégration workflow** :
- Import dans Splunk/ELK pour timeline
- Corrélation avec événements réseau (connexions C2)
- Alerting si `Suspect == OUI`

- --


## Logs Forensics

Fichier : `%TEMP%\WinTools_ThreadCallStackAnalyzer_log.txt`

Exemple :
```
15:42:10 - ========== ThreadCallStackAnalyzer - Démarrage ==========
15:42:11 - Début analyse PID 1337
15:42:12 - Thread 4567 frame 2: RWX détecté
15:42:13 - Thread 4567: ROP chain détecté
15:42:14 - Thread 4567 frame 3: Hook détecté
15:42:15 - Analyse terminée: 87 frame(s) analysé(s)
15:42:30 - Export CSV terminé: C:\Reports\callstack_analysis.csv
```

- --


## Limitations Connues

1. **Suspension threads** : Suspendre threads peut causer deadlocks si thread détient lock critique. L'outil suspend/reprend rapidement (<1 seconde).

2. **Symboles debug** : Résolution fonction requiert PDB. Si absents, affiche `<unknown>`. Télécharger symboles Microsoft :
   ```
   Set _NT_SYMBOL_PATH=SRV*C:\Symbols*https://msdl.microsoft.com/download/symbols
   ```

3. **ASLR** : Adresses modules varient entre exécutions (ASLR). Comparaisons adresses absolues impossibles.

4. **Optimisations compilateur** : Inlining/tail-call optimization peuvent cacher frames. Compiler avec `/Od` (debug) pour call stacks complets.

5. **Threads kernel** : Impossible d'analyser threads s'exécutant en mode kernel (ring 0).

- --


## 🚀 Scénarios d'Utilisation Avancés

### Scénario 1 : Investigation Exploit In-The-Wild

**Contexte** : EDR alerte sur exploitation CVE-2024-xxxx

**Workflow** :
1. Identifier processus victime (ex: MSEDGE.EXE)
2. Exécuter ThreadCallStackAnalyzer sur ce PID
3. Rechercher anomalies :
   - Frames RWX (shellcode stage 1)
   - ROP chains (DEP bypass)
4. Dumper processus complet + régions RWX
5. Reconstruction exploit :
   - Désassembler payload
   - Identifier CVE précise (opcode patterns)
6. Développer détection YARA/Snort

### Scénario 2 : Analyse Malware Inconnu

**Contexte** : Sample malware non détecté par AV

**Workflow** :
1. Exécuter malware dans VM isolée
2. Après 30 secondes, lancer ThreadCallStackAnalyzer
3. Identifier comportements :
   - Hooks API (interception système)
   - Shellcode injection (threads RWX)
4. Documenter techniques MITRE ATT&CK :
   - T1055 (Process Injection)
   - T1056 (Input Capture via hooks)
5. Reverse engineering ciblé sur composants suspects

### Scénario 3 : Hunt Rootkit Usermode

**Contexte** : Suspicion rootkit après incident

**Workflow** :
1. Scanner processus critiques :
   - svchost.exe
   - lsass.exe
   - csrss.exe
2. Pour chaque, analyser threads avec ThreadCallStackAnalyzer
3. Filtrer résultats : `Raison LIKE '%Hook%'`
4. Valider hooks :
   - Légitime (EDR) → Ignorer
   - Inconnu → Investigation approfondie
5. Si rootkit confirmé :
   - Extraction sample (dump module hookant)
   - Nettoyage système (restauration fonctions patchées)

- --


## Outils Complémentaires

| Outil | Usage | Synergie avec ThreadCallStackAnalyzer |
|-------|-------|---------------------------------------|
| **WinDbg** | Debugger avancé | Analyse post-mortem dumps générés |
| **x64dbg** | Debugger GUI | Désassembler adresses suspectes |
| **API Monitor** | Trace API | Valider hooks détectés |
| **scdbg** | Émulateur shellcode | Analyser régions RWX dumpées |
| **ropper** | ROP gadget finder | Identifier gadgets dans ROP chains |
| **IDA Pro** | Désassembleur | Reverse engineering modules hookants |

- --


## Références Forensics

### Techniques d'Attaque

- **Shellcode Injection** : [MITRE ATT&CK T1055](https://attack.mitre.org/techniques/T1055/)
- **Return-Oriented Programming** : [MITRE ATT&CK T1203](https://attack.mitre.org/techniques/T1203/)
- **API Hooking** : [MITRE ATT&CK T1056](https://attack.mitre.org/techniques/T1056/)

### Documentation API

- [StackWalk64](https://learn.microsoft.com/en-us/windows/win32/api/dbghelp/nf-dbghelp-stackwalk64)
- [GetThreadContext](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext)
- [SymFromAddr](https://learn.microsoft.com/en-us/windows/win32/api/dbghelp/nf-dbghelp-symfromaddr)

### Livres Recommandés

- **"Practical Reverse Engineering"** - Bruce Dang (Chapitre 3 : Stack Walking)
- **"The Shellcoder's Handbook"** - Chris Anley (Chapitre 5 : Return-Oriented Programming)
- **"Windows Internals 7th Ed."** - Pavel Yosifovich (Part 1, Chapitre 4 : Threads)

- --


## Support & Contact

**Développé par** : Ayi NEDJIMI Consultants
**Série** : WinToolsSuite - Forensics Mémoire & Processus (3/6)
**Licence** : Usage interne entreprise - Forensics & Security

**Note** : Suspendre threads de processus critiques peut provoquer instabilité système. Utiliser avec précaution.

- --

*Dernière mise à jour : 2025-10-20*


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>