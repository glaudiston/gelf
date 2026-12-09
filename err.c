#include <stdio.h>

struct modrm {
	unsigned char byte;
	unsigned char mod;
};

struct instruction {
	struct modrm modrm;
};

void f(struct instruction instr, unsigned char byte){
	struct modrm modrm = {
		.byte = byte,
		.mod = ((instr.modrm.byte & 192) >> 6),
	};
	printf("byte: %x\n", modrm.byte);
	printf("mod: %x\n", modrm.mod);
}

int main(){
	struct instruction instr = {
		.modrm = {
			.byte=193,
		}
	};
	f(instr, 192);
}
