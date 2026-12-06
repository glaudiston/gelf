#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>

int main() {
    // Obtém o ID efetivo do usuário atual
    uid_t uid = syscall(SYS_geteuid);

    // Converte o ID para ASCII
    char buffer[20];  // Tamanho suficiente para armazenar o valor em ASCII
    int bytes_written = snprintf(buffer, sizeof(buffer), "%u\n", uid);

    // Verifica se houve algum erro na conversão

    // Escreve o valor ASCII no stdout
    if (write(STDOUT_FILENO, buffer, bytes_written) != bytes_written) {
        perror("Erro ao escrever no stdout");
        return 1;
    }

    return 0;
}
