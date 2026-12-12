

; CallBackHandler defined in another file, from cpp
EXTERN CallbackHandler:PROC

; Bridge needs to be passed to NtSetinformationProcess and needs to be public
; which stub that receives control from returned callback, saves state and then gives execution
; to ur cpp code
PUBLIC InstrumentationBridge


.code 

InstrumentationBridge PROC
	; save state for all registers, or kernel will thrash normal execution 
	; r10 to know where to get back 
	pushfq
	push rax
	push rcx
	push rdx
	push r8
	push r9
	push r10
	push r11

	; mov value to what InstrumentationBridge args expects 
	mov rcx, r10
	mov rdx, rax
	sub rsp, 28h
	call CallbackHandler ; our call handler needs 2 args - ret & status 
	add rsp, 28h

	pop r11
	pop r10
	pop r9
	pop r8
	pop rdx
	pop rcx
	pop rax
	popfq
	 

	 jmp r10 ; resume back

InstrumentationBridge ENDP
END
