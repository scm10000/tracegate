/*
 * TraceGate R43 Candidate — Monotonic Start + Normal Completion Marker Workload
 * File: qnx-target-repro/r43-completion-candidate/tracegate-workload-r43-candidate.c
 *
 * NOTE: Candidate source ONLY. Does NOT replace or modify canonical
 *       qnx-target-repro/tracegate-workload.c (c6e74e27...194ae) or native-gate.mjs.
 *
 * Same Monotonic Clock Design:
 *   Uses QNX 8.0 ClockCycles() + TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, ...) so both
 *   userspace ledger timestamps and kernel tracelogger c:0x%016c timestamps share one
 *   monotonic hardware counter:
 *     t_release_ledger <= EVENT:161 <= THREADY <= THRUNNING <= t_work_start_ledger
 *       <= EVENT:162 (START_WORK) < [work body] < EVENT:165 (COMPLETE_OK) <= t_complete_ledger
 *   EVENT:165 is emitted ONLY upon normal completion (failure == 0).
 */
#define _POSIX_C_SOURCE 200809L
#if defined(__QNXNTO__)
#define _QNX_SOURCE 1
#elif defined(TRACEGATE_LINUX_SMOKE) && defined(__linux__)
#define _GNU_SOURCE 1
#else
#error "Compile with QNX SDP 8.0 qcc, or explicit -DTRACEGATE_LINUX_SMOKE on Linux for offline syntax/smoke check"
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
static int marker(int code, int session, unsigned job) {
  return TraceEvent(_NTO_TRACE_INSERTSUSEREVENT, code, session, (int)job) == -1 ? -1 : 0;
}
static uint64_t ticks(void) { return ClockCycles(); }
#else
#define PLATFORM "LINUX_SMOKE_NO_KERNEL_TRACE"
static int marker(int code, int session, unsigned job) {
  (void)code;
  (void)session;
  (void)job;
  return 0;
}
static uint64_t ticks(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) return 0;
  return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}
#endif

enum {
  BEGIN = 160,
  RELEASE = 161,
  START_WORK = 162,
  END = 163,
  SKIP = 164,
  COMPLETE_OK = 165
};

static sem_t armed, go, done;
static atomic_int failure;
static unsigned jobs, deliver, job_id;
static long work_body_ns;
static int overrun_final;
static uint64_t work_start_ts, work_complete_ts;
static int session, worker_tid;
static volatile uint64_t work_sink;

static int pause_nsec(long ns) {
  struct timespec left = { .tv_sec = ns / 1000000000L, .tv_nsec = ns % 1000000000L };
  while (nanosleep(&left, &left) < 0) {
    if (errno != EINTR) return -1;
  }
  return 0;
}

static int wait_sem(sem_t *s) {
  struct timespec deadline;
  if (clock_gettime(CLOCK_REALTIME, &deadline) < 0) return -1;
  deadline.tv_sec += 5;
  int rc;
  do {
    rc = sem_timedwait(s, &deadline);
  } while (rc < 0 && errno == EINTR);
  return rc;
}

static void *worker(void *unused) {
  (void)unused;
  worker_tid = gettid();
  for (unsigned i = 1; i <= deliver; i++) {
    if (sem_post(&armed) < 0 || wait_sem(&go) < 0) {
      failure = 1;
      return NULL;
    }
    if (job_id != i) {
      failure = 1;
      return NULL;
    }

    /* 1. Monotonic work-start timestamp + kernel START_WORK marker (162) */
    work_start_ts = ticks();
    if (!work_start_ts || marker(START_WORK, session, job_id) < 0) {
      failure = 1;
      return NULL;
    }

    /* 2. Deterministic bounded work body (plus optional final-job overrun mode) */
    uint64_t acc = (uint64_t)job_id * UINT64_C(0x9e3779b97f4a7c15);
    for (unsigned step = 0; step < 4096u; step++) {
      acc ^= (acc << 7) ^ (acc >> 3) ^ (uint64_t)step;
    }
    work_sink = acc;

    const long target_ns = (overrun_final && job_id == jobs) ? 90000000L : work_body_ns;
    if (target_ns > 0 && pause_nsec(target_ns) < 0) {
      failure = 1;
      return NULL;
    }

    /* 3. Emit COMPLETE_OK marker (165) ONLY on normal completion, followed by monotonic completion timestamp */
    if (atomic_load(&failure) != 0 || marker(COMPLETE_OK, session, job_id) < 0) {
      failure = 1;
      return NULL;
    }
    work_complete_ts = ticks();
    if (!work_complete_ts || work_complete_ts <= work_start_ts || sem_post(&done) < 0) {
      failure = 1;
      return NULL;
    }
  }
  return NULL;
}

int main(int argc, char **argv) {
  if ((argc != 4 && argc != 5) || strlen(argv[1]) != 8 || argv[1][0] < '1' || argv[1][0] > '7' ||
      strspn(argv[1], "0123456789abcdef") != 8 || strspn(argv[2], "0123456789") != strlen(argv[2]) ||
      strlen(argv[2]) > 3 ||
      (strcmp(argv[3], "normal") != 0 && strcmp(argv[3], "delay") != 0 &&
       strcmp(argv[3], "overrun") != 0 && strcmp(argv[3], "skip") != 0)) {
    fputs(
      "Usage: tracegate-workload-r43-candidate <8 lowercase hex, first 1..7> <jobs 2..128> <normal|delay|overrun|skip> [work_us 0..200000]\n",
      stderr
    );
    return 64;
  }

  work_body_ns = 3000000L; /* default 3.0 ms bounded work body */
  if (argc == 5) {
    if (strspn(argv[4], "0123456789") != strlen(argv[4]) || strlen(argv[4]) > 6) return 64;
    unsigned long us = strtoul(argv[4], NULL, 10);
    if (us > 200000UL) return 64;
    work_body_ns = (long)(us * 1000UL);
  }

  session = (int)strtoul(argv[1], NULL, 16);
  jobs = (unsigned)strtoul(argv[2], NULL, 10);
  if (jobs < 2 || jobs > 128) return 64;

  const int skip = (strcmp(argv[3], "skip") == 0);
  const int delay = (strcmp(argv[3], "delay") == 0);
  overrun_final = (strcmp(argv[3], "overrun") == 0);
  deliver = jobs;

  pthread_t tid;
  if (sem_init(&armed, 0, 0) || sem_init(&go, 0, 0) || sem_init(&done, 0, 0) ||
      marker(BEGIN, session, jobs) < 0 || pthread_create(&tid, NULL, worker, NULL) != 0) {
    return 1;
  }

  for (unsigned i = 1; i <= jobs; i++) {
    if (wait_sem(&armed) < 0 || pause_nsec(15000000L) < 0) {
      failure = 1;
      break;
    }
    if (i == 1 &&
        printf("TG43 %s %s %ld %d %d %u\n", PLATFORM, argv[1], (long)getpid(), gettid(), worker_tid, jobs) < 0) {
      failure = 1;
      break;
    }
    const uint64_t release = ticks();
    if (!release || marker(RELEASE, session, i) < 0) {
      failure = 1;
      break;
    }
    if (skip && i == jobs) {
      if (pause_nsec(100000000L) < 0) {
        failure = 1;
        break;
      }
      const uint64_t observation = ticks();
      if (!observation || marker(SKIP, session, i) < 0 ||
          printf("JOB %u %016" PRIx64 " SKIP %016" PRIx64 " %016" PRIx64 "\n", i, release, observation, observation) < 0) {
        failure = 1;
      }
      break;
    }
    if (delay && i == jobs && pause_nsec(100000000L) < 0) {
      failure = 1;
      break;
    }
    job_id = i;
    if (sem_post(&go) < 0 || wait_sem(&done) < 0 ||
        printf("JOB %u %016" PRIx64 " COMPLETE %016" PRIx64 " %016" PRIx64 "\n",
               i, release, work_start_ts, work_complete_ts) < 0) {
      failure = 1;
      break;
    }
  }

  if (!failure && marker(END, session, jobs) < 0) failure = 1;
  if (!failure && skip) {
    /* Keep worker blocked on intentional final-job skip so no spurious START_WORK/COMPLETE_OK occurs. */
  } else if (!failure && pthread_join(tid, NULL) != 0) {
    failure = 1;
  }

  if (failure) {
    fputs("Incomplete R43 candidate workload: ledger footer suppressed.\n", stderr);
    return 1;
  }
  if (printf("END %s %u\n", argv[1], jobs) < 0 || fflush(stdout) == EOF) return 1;
  return 0;
}
