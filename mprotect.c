#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/mman.h>

int main(void) {

  size_t bytesWritten =0;
  int fd;
  int PageSize;
  char *text = "This is a test";

 if ( (PageSize = sysconf(_SC_PAGE_SIZE)) < 0) {
    perror("sysconf() Error=");
    return -1;
 }

 fd = open("/tmp/mmprotectTest",
             (O_CREAT | O_TRUNC | O_RDWR),
             (S_IRWXU | S_IRWXG | S_IRWXO) );
  if ( fd < 0 ) {
    perror("open() error");
    return fd;
  }

  off_t lastoffset = lseek( fd, 0, SEEK_SET);
  bytesWritten = write(fd, text, strlen(text));
  if (bytesWritten != strlen(text) ) {
    perror("write error. ");
    return -1;
  }

  lastoffset = lseek( fd, PageSize-1, SEEK_SET);
  bytesWritten = write(fd, " ", 1);   /* grow file to 1 page. */
  if ( bytesWritten != 1 ) {
     perror("write error. ");
     return -1;
  }
      /* mmap the file. */
  void *address;
  int len;
   off_t my_offset = 0;
   len = PageSize;   /* Map one page */
   address =
       mmap(NULL, len, PROT_NONE, MAP_SHARED, fd, my_offset);

   if ( address == MAP_FAILED ) {
       perror("mmap error. " );
       return -1;
     }

     if ( mprotect( address, len, PROT_WRITE) < 0 ) {
          perror("mprotect failed with error:");
          return -1;
      }
	   else (void) printf("%s",address);

    close(fd);
    unlink("/tmp/mmprotectTest");
}
