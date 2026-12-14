#define _POSIX_C_SOURCE 200809L
#if defined(__QNXNTO__)
#define _QNX_SOURCE 1
#elif defined(TRACEGATE_LINUX_SMOKE) && defined(__linux__)
#define _GNU_SOURCE 1
#else
#error "Use the QNX 8 SDK, or explicit -DTRACEGATE_LINUX_SMOKE for a non-QNX smoke test"
#endif
#include <errno.h>
#include <inttypes.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef __QNXNTO__
#include <process.h>
#include <sys/neutrino.h>
#include <sys/trace.h>
#define PLATFORM "QNX8"
static int marker(int code, int session, unsigned job){
 return TraceEvent(_NTO_TRACE_INSERTSUSEREVENT,code,session,(int)job)==-1?-1:0;
}
static uint64_t ticks(void){return ClockCycles();}
#else
#define PLATFORM "LINUX_SMOKE_NO_KERNEL_TRACE"
static int marker(int code,int session,unsigned job){(void)code;(void)session;(void)job;return 0;}
static uint64_t ticks(void){
 struct timespec t;
 if(clock_gettime(CLOCK_MONOTONIC,&t)!=0)return 0;
 return (uint64_t)t.tv_sec*UINT64_C(1000000000)+(uint64_t)t.tv_nsec;
}
#endif

enum {BEGIN=160, RELEASE=161, WORK=162, END=163, SKIP=164};
static sem_t armed,go,done;
static atomic_int failure;
static unsigned jobs,deliver,job_id;
static uint64_t first;
static int session,worker_tid;
static volatile unsigned work_sink;

static int pause_nsec(long ns){
 struct timespec left={.tv_sec=0,.tv_nsec=ns};
 while(nanosleep(&left,&left)<0)if(errno!=EINTR)return -1;
 return 0;
}
static int wait_sem(sem_t *s){
 struct timespec deadline;
 if(clock_gettime(CLOCK_REALTIME,&deadline)<0)return -1;
 deadline.tv_sec+=5;
 int rc;
 do{rc=sem_timedwait(s,&deadline);}while(rc<0&&errno==EINTR);
 return rc;
}
static void *worker(void *unused){
 (void)unused;
 worker_tid=gettid();
 for(unsigned i=1;i<=deliver;i++){
  if(sem_post(&armed)<0||wait_sem(&go)<0){failure=1;return NULL;}
  if(job_id!=i){failure=1;return NULL;}
  /* Timestamp first logical workload operation, independent of trace records. */
  first=ticks();
  work_sink=job_id*17u;
  if(!first||marker(WORK,session,job_id)<0||sem_post(&done)<0){failure=1;return NULL;}
 }
 return NULL;
}
int main(int argc,char **argv){
 if(argc!=4||strlen(argv[1])!=8||argv[1][0]<'1'||argv[1][0]>'7'||
    strspn(argv[1],"0123456789abcdef")!=8||strspn(argv[2],"0123456789")!=strlen(argv[2])||
    strlen(argv[2])>3||(!strcmp(argv[3],"normal")?0:strcmp(argv[3],"delay")&&strcmp(argv[3],"skip"))){
  fputs("Usage: tracegate-workload <8 lowercase hex, first 1..7> <jobs 2..128> <normal|delay|skip>\n",stderr);
  return 64;
 }
 session=(int)strtoul(argv[1],NULL,16);jobs=(unsigned)strtoul(argv[2],NULL,10);
 if(jobs<2||jobs>128)return 64;
 const int skip=!strcmp(argv[3],"skip"),delay=!strcmp(argv[3],"delay");
 /* For a withheld final job the worker must remain blocked until the END marker. */
 deliver=jobs;
 pthread_t tid;
 if(sem_init(&armed,0,0)||sem_init(&go,0,0)||sem_init(&done,0,0)||marker(BEGIN,session,jobs)<0||
    pthread_create(&tid,NULL,worker,NULL)!=0)return 1;
 for(unsigned i=1;i<=jobs;i++){
  if(wait_sem(&armed)<0||pause_nsec(15000000)<0){failure=1;break;}
  if(i==1&&printf("TG9 %s %s %ld %d %d %u\n",PLATFORM,argv[1],(long)getpid(),gettid(),worker_tid,jobs)<0){failure=1;break;}
  const uint64_t release=ticks();
  if(!release||marker(RELEASE,session,i)<0){failure=1;break;}
  if(skip&&i==jobs){
   if(pause_nsec(100000000)<0){failure=1;break;}
   const uint64_t observation=ticks();
   if(!observation||marker(SKIP,session,i)<0||
      printf("JOB %u %016" PRIx64 " SKIP %016" PRIx64 "\n",i,release,observation)<0)failure=1;
   break;
  }
  if(delay&&i==jobs&&pause_nsec(100000000)<0){failure=1;break;}
  job_id=i;
  if(sem_post(&go)<0||wait_sem(&done)<0||
     printf("JOB %u %016" PRIx64 " START %016" PRIx64 "\n",i,release,first)<0){failure=1;break;}
 }
 if(!failure&&marker(END,session,jobs)<0)failure=1;
 if(!failure&&skip){
  /* Process exit terminates the still-blocked worker after the observed interval.
     Never signal it and accidentally turn an intentional skip into work. */
 }else if(!failure&&pthread_join(tid,NULL)!=0)failure=1;
 if(failure){fputs("Incomplete workload: ledger footer suppressed.\n",stderr);return 1;}
 if(printf("END %s %u\n",argv[1],jobs)<0||fflush(stdout)==EOF)return 1;
 return 0;
}
