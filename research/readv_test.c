#define _GNU_SOURCE
#include <sys/uio.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#define PAGE 0x1000ul
static double now(){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static void test(int useNull){
    int pipefd[2];pipe(pipefd);
    fcntl(pipefd[0],F_SETPIPE_SZ,2*PAGE);fcntl(pipefd[1],F_SETPIPE_SZ,2*PAGE);
    int cap=fcntl(pipefd[0],F_GETPIPE_SZ);
    char*dummy=calloc(1,PAGE);
    struct iovec iov[14];memset(iov,0,sizeof(iov));
    iov[8].iov_base=dummy;iov[8].iov_len=PAGE;
    iov[9].iov_base=dummy;iov[9].iov_len=(2*PAGE-12)-PAGE;
    if(useNull){iov[10].iov_base=NULL;iov[10].iov_len=0;}
    else{iov[10].iov_base=dummy;iov[10].iov_len=0;}
    iov[11].iov_base=dummy;iov[11].iov_len=28;
    iov[12].iov_base=dummy;iov[12].iov_len=5;
    iov[13].iov_base=dummy;iov[13].iov_len=4;
    pid_t h=fork();
    if(h==0){close(pipefd[0]);
        char*buf=calloc(1,2*PAGE);
        double t0=now();
        ssize_t w=write(pipefd[1],buf,2*PAGE);
        fprintf(stderr,"  helper wrote %zd at %.3f\n",w,now()-t0);
        usleep(3000000); // keep write end open 3s
        write(pipefd[1],"AAAAAAAAAA",10);
        close(pipefd[1]);_exit(0);}
    close(pipefd[1]);
    double t0=now();
    ssize_t rv=readv(pipefd[0],iov,14);
    fprintf(stderr,"useNull=%d cap=%d readv rv=%zd elapsed=%.3fs\n",useNull,cap,rv,now()-t0);
    close(pipefd[0]);int st;waitpid(h,&st,0);free(dummy);
}
int main(void){setvbuf(stderr,NULL,_IONBF,0);
    fprintf(stderr,"--- with NULL iov[10] ---\n");test(1);
    fprintf(stderr,"--- with zero-len non-NULL iov[10] ---\n");test(0);
    return 0;}