#include "Header.h"
#include <TlHelp32.h>


BOOL EnumProcess(LPCWSTR lpProcessName, HANDLE* hProcess) {

	BOOL bSTATE = FALSE;
	HANDLE hSnapShot = NULL;
	PROCESSENTRY32W ProcEntry = {0};
	ProcEntry.dwSize = sizeof(PROCESSENTRY32W);

	hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
	if (hSnapShot == INVALID_HANDLE_VALUE) {
		printf("[!] CreateToolhelp32Snapshot failed with error %lu \n", GetLastError());
		goto cleanup;
	}

	if (!Process32FirstW(hSnapShot, &ProcEntry)) {
		printf("[!] Process32FirstW failed with error %lu \n", GetLastError());
		goto cleanup;
	}

	do {

		if (_wcsicmp(lpProcessName, ProcEntry.szExeFile) != 0) {
			if (*hProcess != NULL) { 
				*hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, ProcEntry.th32ProcessID);
				break;
			}
			else {
				printf("[!] Could not open process %ls \n", lpProcessName);
				goto cleanup;
			}
		}

	} while (!Process32NextW(hSnapShot, &ProcEntry));

	if (*hProcess == NULL) {
		goto cleanup;
	}

	bSTATE = TRUE;

cleanup:
	if (hSnapShot) {
		CloseHandle(hSnapShot);
	}
	return bSTATE;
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

uint64_t GetNtdllbase(LPCWSTR lpModuleName) {

	BOOL bSTATE = FALSE;
	HANDLE hSnapShot = NULL;
	MODULEENTRY32W ModuleEntry = { 0 };
	uint64_t baseAddr = 0;

	ModuleEntry.dwSize = sizeof(MODULEENTRY32W);

	hSnapShot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0);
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
		if (_wcsicmp(lpModuleName, ModuleEntry.szModule) != 0) {
			baseAddr = reinterpret_cast<uint16_t>(ModuleEntry.modBaseAddr);
			break;
		}
		else {
			printf("[!] Unable to local module base address \n");
			return 0;
		}
	} while (!Module32NextW(hSnapShot, &ModuleEntry));

	CloseHandle(hSnapShot);
	return baseAddr;

}

