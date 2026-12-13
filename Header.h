#pragma once

#include <iostream>
#include <Windows.h>
#include <stdio.h>
#include <winnt.h>
#include <winternl.h>
#include <cstdint>




// resolve func and it sets info for the specific process
// running process setting changing - classes changes settings
using pfNtSetInformationProcess = NTSTATUS(NTAPI*)( // our func for registering a callback
	HANDLE ProcessHandle,
	ULONG ProcessInformationClass,
	PVOID ProcessInformation,
	ULONG ProcessInformationLength
	);


typedef struct _PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION {
	ULONG Version;
	ULONG Reserved;
	PVOID Callback;
} PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION, * PPROCESS_INFORMATION_CALLBACK_INFORMATION;




BOOL GetProcessIdHandle(wchar_t* lpProcessname, HANDLE* hProcess);
int findpattern(const unsigned char* data, size_t size, unsigned char byteVal);
uint64_t GetNtdllbase(LPCWSTR lpModuleName, DWORD targetPid);