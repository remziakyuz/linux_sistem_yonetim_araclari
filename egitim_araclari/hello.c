#include <stdio.h>
#include <stdlib.h>

int main() {
    char *leak = malloc(5); // Allocate 1 byte of memory

    if (leak == NULL) {
        printf("Memory allocation failed.\n");
        return 1;
    }

    // Intentional memory leak: not freeing the allocated memory
    // free(leak); // This line should be uncommented to prevent the memory leak

    printf("Hello World\n");
    return 0;
}


