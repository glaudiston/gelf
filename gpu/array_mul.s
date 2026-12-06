.section .data
kernel_source:
    .asciz "array_mul.cl"
kernel_name:
    .asciz "array_mul"

.section .bss
.lcomm buffer, 1024
.lcomm platform_id, 8
.lcomm device_id, 8
.lcomm context, 8
.lcomm command_queue, 8
.lcomm program, 8
.lcomm kernel, 8
.lcomm a_buffer, 8
.lcomm b_buffer, 8
.lcomm result_buffer, 8

.section .text
.globl _start
_start:
    # Align the stack
    and $0xFFFFFFFFFFFFFFF0, %rsp

    # Initialize OpenCL
    # Get platform ID
    lea platform_id(%rip), %rdi  # First argument: platform_id pointer
    mov $1, %rsi                 # Second argument: num_entries (1)
    mov $0, %rdx                 # Third argument: platforms (NULL)
    call clGetPlatformIDs
#
#    # Check for errors
#    test %rax, %rax
#    jnz .error_handler
#
#    # Get device ID
#    lea device_id(%rip), %rdi    # First argument: device_id pointer
#    mov $1, %rsi                 # Second argument: num_entries (1)
#    lea platform_id(%rip), %rdx  # Third argument: platform_id pointer
#    mov $0, %rcx                 # Fourth argument: devices (NULL)
#    call clGetDeviceIDs
#
#    # Check for errors
#    test %rax, %rax
#    jnz .error_handler
#
#    # Create context
#    lea context(%rip), %rdi      # First argument: context pointer
#    lea device_id(%rip), %rsi    # Second argument: device_id pointer
#    mov $1, %rdx                 # Third argument: num_devices (1)
#    mov $0, %rcx                 # Fourth argument: properties (NULL)
#    mov $0, %r8                  # Fifth argument: pfn_notify (NULL)
#    mov $0, %r9                  # Sixth argument: user_data (NULL)
#    call clCreateContext
#
#    # Check for errors
#    test %rax, %rax
#    jnz .error_handler
#
#    # Create command queue
#    lea command_queue(%rip), %rdi  # First argument: command_queue pointer
#    lea context(%rip), %rsi        # Second argument: context pointer
#    lea device_id(%rip), %rdx      # Third argument: device_id pointer
#    mov $0, %rcx                   # Fourth argument: properties (NULL)
#    call clCreateCommandQueue

    # Check for errors
    test %rax, %rax
    jnz .error_handler

    # Exit program
    mov $60, %rax  # syscall: exit
    xor %rdi, %rdi # status 0
    syscall

.error_handler:
    # Handle errors (e.g., print an error message and exit)
    mov $60, %rax  # syscall: exit
    mov $1, %rdi   # status 1
    syscall
