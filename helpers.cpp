#include "Header.h"
#include <TlHelp32.h>
#include <Psapi.h>

BOOL GetProcessIdHandle(wchar_t* lpProcessname, HANDLE *hProcess) {
	PROCESSENTRY32W entry;
	entry.dwSize = sizeof(PROCESSENTRY32W);

	HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (snapshot == INVALID_HANDLE_VALUE) {
		printf("[!] Invalid CreateToolhelp32Snapshot handle \n");
		return FALSE;
	}
	if (Process32FirstW(snapshot, &entry)) { 
	
	do {
			if (_wcsicmp(entry.szExeFile, lpProcessname) == 0) {
				*hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, entry.th32ProcessID);

				if (*hProcess != NULL) {
					CloseHandle(snapshot);
					return TRUE;
				}
				else {
					printf("[!] OpenProcess failed with error %lu \n", GetLastError());
					CloseHandle(snapshot);
					return FALSE;
				}

			}
	} while (Process32NextW(snapshot, &entry) == TRUE);

	}

	printf("[!] Process %ls not found \n", lpProcessname);

	CloseHandle(snapshot);
	return FALSE;
}


int findpattern(const unsigned char* data, size_t size, unsigned char byteVal) {

	// find place holder offset 
	for (size_t i = 0; i < size - 8; i++) {
		if (data[i] == byteVal && data[i + 1] == byteVal && data[i + 2] == byteVal && data[i + 3] == byteVal && data[i + 4] == byteVal && data[i + 5] == byteVal && data[i + 6] == byteVal && data[i + 7] == byteVal) {
			return (int)i;
		}
	}

	return -1;
}


uint64_t GetNtdllbase(HANDLE hProc) {
	HMODULE hMods[1024];
	DWORD cbNeeded;
	uint64_t ntdllBase = 0;

	// Get a list of all modules in the target process
	if (EnumProcessModulesEx(hProc, hMods, sizeof(hMods), &cbNeeded, LIST_MODULES_ALL)) {
		for (unsigned int i = 0; i < (cbNeeded / sizeof(HMODULE)); i++) {
			wchar_t szModName[MAX_PATH];
			// Get the module name
			if (GetModuleFileNameExW(hProc, hMods[i], szModName, sizeof(szModName) / sizeof(wchar_t))) {

				// Check if it's ntdll.dll
				if (wcsstr(szModName, L"ntdll.dll")) {
					ntdllBase = (uint64_t)hMods[i];
					break;
				}
			}
		}
	}
	else {
		printf("[!] EnumProcessModulesEx failed. Error: %lu\n", GetLastError());
	}
	return ntdllBase;
}
