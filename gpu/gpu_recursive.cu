#include <cuda_runtime.h>
#include <stdio.h>

__global__ void recursive_kernel(int *data, int depth) {
    if (depth > 0) {
        data[threadIdx.x] += depth;
        recursive_kernel<<<1, 1>>>(data, depth - 1);
    }
}

int main() {
    int h_data[1] = {0};
    int *d_data;
    cudaMalloc(&d_data, sizeof(int));
    cudaMemcpy(d_data, h_data, sizeof(int), cudaMemcpyHostToDevice);

    recursive_kernel<<<1, 1>>>(d_data, 5);

    cudaMemcpy(h_data, d_data, sizeof(int), cudaMemcpyDeviceToHost);
    cudaFree(d_data);

    printf("Result: %d\n", h_data[0]);
    return 0;
}
