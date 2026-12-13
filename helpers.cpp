#include "Header.h"
#include <TlHelp32.h>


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

uint64_t GetNtdllbase(LPCWSTR lpModuleName, DWORD targetPid) {

	BOOL bSTATE = FALSE;
	HANDLE hSnapShot = NULL;
	MODULEENTRY32W ModuleEntry = { 0 };
	uint64_t baseAddr = 0;

	ModuleEntry.dwSize = sizeof(MODULEENTRY32W);

	hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, targetPid);
	if (hSnapShot == INVALID_HANDLE_VALUE) {
		printf("[!] CreateToolhelp32Snapshot failed with error %lu \n", GetLastError());
		return 0;
	}

	if (!Module32FirstW(hSnapShot, &ModuleEntry)) {
		printf("[!] Module32FirstWfailed with error %lu \n", GetLastError());
		return 0;
	}

	do {
		// find the base address
		if (_wcsicmp(lpModuleName, ModuleEntry.szModule) == 0) {
			baseAddr = (uint64_t)ModuleEntry.modBaseAddr;
			break;
		}
	} while (!Module32NextW(hSnapShot, &ModuleEntry));

	CloseHandle(hSnapShot);
	return baseAddr;

}

