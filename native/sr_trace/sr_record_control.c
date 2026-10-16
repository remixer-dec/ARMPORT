/* Bounded CLI for the same-UID/root diagnostic control socket, via ADB MCP. */
#define _GNU_SOURCE 1
#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3 || strlen(argv[1]) < 16 || strlen(argv[1]) > 78 || strlen(argv[2]) > 48) return 2;
    for (const char *p=argv[1]; *p; ++p)
        if (!isalnum((unsigned char)*p) && *p!='_' && *p!='-') return 2;
    if (strchr(argv[2], '\n') || strchr(argv[2], '\r')) return 2;
    struct sockaddr_un address = {.sun_family=AF_UNIX};
    int n=snprintf(address.sun_path+1,sizeof(address.sun_path)-1,"armport-sr-%s",argv[1]);
    if(n<0 || n>=(int)sizeof(address.sun_path)-1)return 2;
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0)return 2;
    struct timeval timeout={15,0};
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) ||
       setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)) ||
       connect(fd,(struct sockaddr *)&address,offsetof(struct sockaddr_un,sun_path)+1+(size_t)n)) {
        close(fd);return 2;
    }
    char command[64];n=snprintf(command,sizeof(command),"%s\n",argv[2]);
    size_t sent=0;
    while(sent<(size_t)n){
        ssize_t count=send(fd,command+sent,(size_t)n-sent,MSG_NOSIGNAL);
        if(count<0 && errno==EINTR)continue;
        if(count<=0){close(fd);return 2;}
        sent+=(size_t)count;
    }
    char reply[80];size_t size=0;
    while(size<sizeof(reply)-1){
        ssize_t count=read(fd,reply+size,1);
        if(count<0 && errno==EINTR)continue;
        if(count!=1)break;
        if(reply[size++]=='\n')break;
    }
    close(fd);reply[size]=0;
    if(!size || reply[size-1]!='\n')return 2;
    fputs(reply,stdout);
    return strncmp(reply,"OK",2) ? 2:0;
}
