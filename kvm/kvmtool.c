// https://david942j.blogspot.com/2018/10/note-learning-kvm-implement-your-own.html
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/kvm.h>
#include <stdio.h>
#include <sys/mman.h>
#include <stdlib.h>
#define KVMIO 0xAE
#define KVM_CREATE_VM _IO(KVMIO, 0x01)

#define KVM_VM_TYPE_X86_64 0

int virtualization_unsupported(){
	FILE *fp = fopen("/proc/cpuinfo", "r");
	char line[128];
	int has_vmx = 0, has_svm = 0;

	while (fgets(line, sizeof(line), fp)) {
		if (strstr(line, "vmx")) {
			has_vmx = 1; break;
		}
		if (strstr(line, "svm")) {
			has_svm = 1; break;
		}
	}

	fclose(fp);
	return (has_vmx + has_svm) == 0;
}

void setup_page_tables(void *mem, struct kvm_sregs *sregs)
{
	uint64_t pml4_addr = 0x1000;
	uint64_t *pml4 = (void *)(mem + pml4_addr);
	uint64_t pdpt_addr = 0x2000;
	uint64_t *pdpt = (void *)(mem + pdpt_addr);
	uint64_t pd_addr = 0x3000;
	uint64_t *pd = (void *)(mem + pd_addr);

	pml4[0] = 3 | pdpt_addr; // PDE64_PRESENT | PDE64_RW | pdpt_addr
	pdpt[0] = 3 | pd_addr; // PDE64_PRESENT | PDE64_RW | pd_addr
	pd[0] = 3 | 0x80; // PDE64_PRESENT | PDE64_RW | PDE64_PS
	
	sregs->cr3 = pml4_addr;
	sregs->cr4 = 1 << 5; // CR4_PAE;
	sregs->cr4 |= 0x600; // CR4_OSFXSR | CR4_OSXMMEXCPT /* enable SSE instructions */
	sregs->cr0 = 0x80050033; // CR0_PE | CR0_MP | CR0_ET | CR0_NE | CR0_WP | CR0_AM | CR0_PG
	sregs->efer = 0x500; // EFER_LME | EFER_LMA
}

void setup_segment_registers(struct kvm_sregs *sregs)
{
	struct kvm_segment seg = {
		.base = 0,
		.limit = 0xffffffff,
		.selector = 1 << 3,
		.present = 1,
		.type = 11, // execute, read, acessed
		.dpl = 0, // privilege level 0
		.db = 0,
		.s = 1,
		.l = 1,
		.g = 1,
	};
	sregs->cs = seg;
	seg.type = 3; // read/write, accessed
	seg.selector = 2 << 3;
	sregs->ds = sregs->es = sregs->fs = sregs->gs = sregs->ss = seg;
}

int main(){
	if ( virtualization_unsupported() ) {
		perror("this cpu does not support svm or vmx virtualization");
		return 1;
	}

	int kvm_fd = open("/dev/kvm", O_RDWR);
	if (kvm_fd < 0) {
		perror("failed to open /dev/kvm");
		return 2;
	}
	int vm_fd = ioctl(kvm_fd, KVM_CREATE_VM, KVM_VM_TYPE_X86_64);
	if (vm_fd < 0) {
		perror("failed to create the vm");
		close(kvm_fd);
		return 3;
	}
	int mem_size = 536870912;
	uint64_t mem_addr = (uint64_t) mmap(NULL, mem_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if ( (int)mem_addr == -1 ) {
		perror("unable to mmap memory");
		return 4;
	}
	struct kvm_userspace_memory_region mem = {
		.slot = 0,
		.flags = 0,
		.guest_phys_addr = 0,
		.memory_size = mem_size, // 512M
		.userspace_addr = mem_addr,
	};
	if (ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &mem) < 0) {
		perror("failed KVM_SET_USER_MEMORY_REGION");
		return 5;
	}

	int vcpu_fd = ioctl(vm_fd, KVM_CREATE_VCPU, 0);
	if (vcpu_fd < 0) {
		perror("failed KVM_CREATE_VCPU");
		return 6;
	}
	size_t vcpu_mmap_size = ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, NULL);
	if (vcpu_mmap_size <= 0) {
		perror("failed KVM_GET_VCPU_MMAP_SIZE");
		return 7;
	}
	struct kvm_run *run = mmap(NULL, vcpu_mmap_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu_fd, 0);
	if (run == MAP_FAILED) {
		perror("failed mmap kvm_run");
		return 8;
	}

	struct kvm_regs regs = {0};
	if (ioctl(vcpu_fd, KVM_GET_REGS, &regs) < 0) {
		perror("failed KVM_GET_REGS");
		return 9;
	}

	int elf_size = 178;
	FILE *elf_file = fopen("../tests/test_hello_world", "rb");
	if (elf_file == NULL) {
		perror("fopen elf failed");
		return 10;
	}

	int user_entry = 0x000;
	if ( fread((void*)mem.userspace_addr + user_entry, elf_size, 1, elf_file) <= 0 ) {
		perror("fail to load elf");
		return 11;
	}
	fclose(elf_file);

	// blog sample code (kernel mode 64bit): 
	//uint8_t code[] = "\x48\xB8\x41\x42\x43\x44\x31\x32\x33\nj\bY\xBA\x17\x02\x00\x00\xEEH\xC1\xE8\b\xE2\xF9\xF4";
	uint8_t code[] = "\x48\xc7\xc0\x01\x00\x00\x00" // rax = 0x01 =  sys_write
		"\x48\xc7\xc7\x01\x00\x00\x00" // rdi = 1 // stdout
		"\x48\xc7\xc6\xa6\x00\x00\x00" // rsi = string addr
		"\x48\xc7\xc2\x0b\x00\x00\x00" // rdx = 11 bytes
		"\x0f\x05" // syscall
		"\x48\xc7\xc0\x3c\x00\x00\x00" // rax = 3c =  sys_exit
		"\x48\xc7\xc7\x00\x00\x00\x00" // rdi = 0
		"\x0f\x05" // syscall
		"\x68\x65\x6c\x6c\x6f\x20\x77\x6f\x72\x6c\x64\x00"; // hello world\0
	memcpy((void*)((size_t)mem.userspace_addr + user_entry), code, sizeof(code));

	regs.rip = 0x00; // set entry point
	regs.rsp = 0x100000; // stack addr
	regs.rflags = 0x2; // in x86 the 2 bit  should always be set
	if (ioctl(vcpu_fd, KVM_SET_REGS, &regs) < 0) {
		perror("failed KVM_SET_REGS");
		return 12;
	}

	struct kvm_sregs sregs;
	ioctl(vcpu_fd, KVM_GET_SREGS, &sregs);
	sregs.cs.base = sregs.cs.selector = 0; // let base of code segment equal to zero (16bit mode)
	setup_page_tables((void *)mem.userspace_addr, &sregs);
	setup_segment_registers(&sregs);
	ioctl(vcpu_fd, KVM_SET_SREGS, &sregs);

	int done = 0;
	for (;;) {
		if (ioctl(vcpu_fd, KVM_RUN, 0) < 0 ) {
			perror("failed KVM_RUN");
			break;
		}
		switch (run->exit_reason) {
			case KVM_EXIT_IO:
			{
				printf("IO port: %x, data: %x\n", run->io.port, *(int *)((char *)run + run->io.data_offset));
				uint64_t data_offset = run->io.data_offset;
				uint16_t port = run->io.port;
				uint32_t size = run->io.size;
				uint8_t *data = (uint8_t *)((char *)run + data_offset);

				if (run->io.direction == KVM_EXIT_IO_IN) {
					printf("read from port: 0x%x, size: %u\n", port, size);
					for ( uint32_t i = 0; i < size; i++ ){
						printf("%02x ", data[i]);
					}
					printf("\n...\n"); fflush(stdout);
					char buf[2];
					read(0, &buf, size);
					for (uint32_t i = 0; i < size; i++) {
						data[i] = buf[i];
					}
					continue;
				} else if (run->io.direction == KVM_EXIT_IO_OUT) {
					printf("write %i to port: 0xa%x, data: ", size , port);
					for ( uint32_t i = 0; i < size; i++ ){
						printf("i=%i[%02x] %c", i, data[i], data[i]);
					}
					printf("\n");
				}
				continue;
				break;
			}
			case KVM_EXIT_SHUTDOWN:
				if (ioctl(vcpu_fd, KVM_GET_REGS, &regs) < 0) {
					perror("failed KVM_GET_REGS");
					return 12;
				}
				printf("\nrip=0x%x", regs.rip);
				if ( *(short*)(mem_addr + regs.rip) == (short) 0x050f ) {
					if ( regs.rax == 0x01 ) {
						printf("\nsys_write(%i,%x, %i): ", regs.rdi,regs.rsi, regs.rdx); fflush(stdout);
						write(regs.rdi, (void*) (mem_addr + regs.rsi), regs.rdx);
					} else if ( regs.rax == 0x3c ) {
						printf("\nsys_exit(%i)", regs.rdi);
						exit(regs.rdi);
					} else {
						printf("\nsyscall, rax=%x, rdi=%x, rsi=%x, rdx=%x", regs.rax, regs.rdi, regs.rsi, regs.rdx);
					}
					regs.rip += 2;
					ioctl(vcpu_fd, KVM_SET_REGS, &regs);
					continue;
				}
				printf("VM shutdown\n");
				done = 1;
				break;
			case KVM_EXIT_MMIO:
				printf("EXIT MMIO");
				done = 1;
				break;
			case KVM_EXIT_HLT:
				printf("KVM_EXIT_HLT");
				done = 1;
				break;
			default:
				fprintf(stderr, "Unknown exit reason: %d\n", run->exit_reason);
				done = 1;
		}
		if (done) break;
	}
	close(vm_fd);
	close(kvm_fd);
	return 0;
}
