#include <stdlib.h>
#include <string.h>

/* Демонстрационный файл для проверки Security Gate.
 * Содержит намеренные дефекты из критических классов CWE. */

void demo_gate(const char *input)
{
    char buf[8];
    int arr[4];
    char *p;

    strcpy(buf, input);   /* потенциальное переполнение буфера */
    arr[4] = 0;           /* выход за границу массива */

    p = (char *)malloc(16);
    free(p);
    free(p);              /* повторное освобождение */
}
