//--------------------------------------------------------------------------
// Copyright (C) 2026-2026 Cisco and/or its affiliates. All rights reserved.
//
// This program is free software; you can redistribute it and/or modify it
// under the terms of the GNU General Public License Version 2 as published
// by the Free Software Foundation.  You may not use, modify or distribute
// this program under any other version of the GNU General Public License.
//
// This program is distributed in the hope that it will be useful, but
// WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// General Public License for more details.
//
// You should have received a copy of the GNU General Public License along
// with this program; if not, write to the Free Software Foundation, Inc.,
// 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
//--------------------------------------------------------------------------
// mitigator_exec.cc author Cisco

#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "mitigator_exec.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#include <pthread.h>
#include <vector>

#include "log/messages.h"
#include "main/snort_config.h"

using namespace snort;

static constexpr int SOCKETPAIR_FDS = 2;

static std::string s_exec_value;
static MitigatorExecMode s_exec_mode = MitigatorExecMode::THREAD;
static int s_socket_fd = -1;
static pid_t s_child_pid = 0;
static pthread_t s_thread_id = 0;
static bool s_deferred_start = false;
static int s_devnull_fd = -1;

static std::vector<std::string> parse_exec(const std::string& value)
{
    std::vector<std::string> tokens;
    std::string::size_type start = 0;

    while ( start <= value.size() )
    {
        auto pos = value.find(',', start);
        if ( pos == std::string::npos )
        {
            tokens.push_back(value.substr(start));
            break;
        }
        tokens.push_back(value.substr(start, pos - start));
        start = pos + 1;
    }

    return tokens;
}

static std::vector<char*> build_argv(const std::vector<std::string>& tokens, char* pid_buf)
{
    std::vector<char*> argv;
    for ( const auto& t : tokens )
        argv.push_back(const_cast<char*>(t.c_str()));
    argv.push_back(pid_buf);
    argv.push_back(nullptr);
    return argv;
}

static void close_inherited_fds()
{
#if defined(__linux__) && defined(__NR_close_range)
    if ( syscall(__NR_close_range, STDERR_FILENO + 1, ~0U, 0) == 0 )
        return;
#endif

#if defined(__FreeBSD__) && defined(CLOSE_RANGE_CLOEXEC)
    if ( close_range(STDERR_FILENO + 1, ~0U, 0) == 0 )
        return;
#endif

    int max_fd = 65536;

#ifdef RLIMIT_NOFILE
    struct rlimit rl;
    if ( getrlimit(RLIMIT_NOFILE, &rl) == 0 )
    {
        if ( rl.rlim_max != RLIM_INFINITY )
            max_fd = rl.rlim_max;
    }
#endif

    for ( int fd = STDERR_FILENO + 1; fd < max_fd; ++fd )
        close(fd);
}

static void exec_loop(int sock_fd, const std::vector<std::string>& tokens, bool is_process)
{
    FILE* fp = fdopen(sock_fd, "r");
    if ( !fp )
    {
        fprintf(stderr, "snort_mitigator: fdopen failed: %s\n", strerror(errno));
        close(sock_fd);
        return;
    }

    char buf[32];
    while ( fgets(buf, sizeof(buf), fp) )
    {
        // strip trailing newline
        size_t len = strlen(buf);
        if ( len > 0 and buf[len - 1] == '\n' )
            buf[len - 1] = '\0';

        if ( buf[0] == '\0' )
            continue;

        // Build argv BEFORE fork to avoid malloc/std::vector in multithreaded child
        auto argv = build_argv(tokens, buf);
        const char* exec_path = tokens[0].c_str();

        pid_t script_pid = fork();
        if ( script_pid < 0 )
        {
            fprintf(stderr, "snort_mitigator: fork failed for script: %s\n", strerror(errno));
            continue;
        }

        if ( script_pid == 0 )
        {
            if ( s_devnull_fd >= 0 )
                dup2(s_devnull_fd, STDIN_FILENO);

            umask(077);

            if ( !is_process )
                signal(SIGCHLD, SIG_DFL);

            close_inherited_fds();
            execv(exec_path, argv.data());

            const char msg[] = "snort_mitigator: execv failed\n";
            (void)write(STDERR_FILENO, msg, sizeof(msg) - 1);
            _exit(127);
        }

        int status = 0;
        pid_t rc;

        while ( (rc = waitpid(script_pid, &status, 0)) < 0 and errno == EINTR )
            ;

        if ( rc < 0 and errno == ECHILD )
        {
            // Child was automatically reaped (SIGCHLD = SIG_IGN inherited).
            // This can happen in thread mode if Snort's signal setup uses SIG_IGN.
        }
        else if ( rc > 0 )
        {
            if ( WIFEXITED(status) and WEXITSTATUS(status) != 0 )
                fprintf(stderr, "snort_mitigator: script exited with status %d\n", WEXITSTATUS(status));
            else if ( WIFSIGNALED(status) )
                fprintf(stderr, "snort_mitigator: script killed by signal %d\n", WTERMSIG(status));
        }
        else if ( rc < 0 )
        {
            fprintf(stderr, "snort_mitigator: waitpid failed: %s\n", strerror(errno));
        }
    }

    fclose(fp);

    if ( !is_process and s_devnull_fd >= 0 )
    {
        close(s_devnull_fd);
        s_devnull_fd = -1;
    }
}

static bool fork_child()
{
    auto tokens = parse_exec(s_exec_value);
    if ( tokens.empty() or tokens[0].empty() )
        return false;

    int fds[SOCKETPAIR_FDS];
#ifdef SOCK_CLOEXEC
    if ( socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) < 0 )
#else
    if ( socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0 )
#endif
    {
        WarningMessage("snort_mitigator: socketpair failed: %s\n", strerror(errno));
        return false;
    }

    pid_t pid = fork();
    if ( pid < 0 )
    {
        close(fds[0]);
        close(fds[1]);
        WarningMessage("snort_mitigator: fork failed: %s\n", strerror(errno));
        return false;
    }

    if ( pid == 0 )
    {
        close(fds[0]);
#ifdef __linux__
        prctl(PR_SET_NAME, "snort3_sig_exec");
#endif
        // cppcheck-suppress ignoredReturnValue
        freopen("/dev/null", "r", stdin);
        // cppcheck-suppress ignoredReturnValue
        freopen("/dev/null", "w", stdout);
        umask(077);

        struct sigaction sa;
        sa.sa_handler = SIG_DFL;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = 0;
        sigaction(SIGCHLD, &sa, nullptr);
        sigaction(SIGABRT, &sa, nullptr);
        sigaction(SIGSEGV, &sa, nullptr);
        sigaction(SIGBUS, &sa, nullptr);
        sigaction(SIGILL, &sa, nullptr);
        sigaction(SIGFPE, &sa, nullptr);

        exec_loop(fds[1], tokens, true);
        _exit(0);
    }

    close(fds[1]);
    s_socket_fd = fds[0];
    s_child_pid = pid;

    LogMessage("snort_mitigator: started child process PID %d, script %s\n",
        s_child_pid, tokens[0].c_str());

    return true;
}

struct ThreadArgs
{
    // cppcheck-suppress uninitMemberVarNoCtor
    int sock_fd;
    std::vector<std::string> tokens;
};

static void* thread_entry(void* arg)
{
    ThreadArgs* targs = static_cast<ThreadArgs*>(arg);
    exec_loop(targs->sock_fd, targs->tokens, false);
    delete targs;
    return nullptr;
}

static bool start_thread()
{
    auto tokens = parse_exec(s_exec_value);
    if ( tokens.empty() or tokens[0].empty() )
        return false;

    s_devnull_fd = open("/dev/null", O_RDWR);
    if ( s_devnull_fd < 0 )
    {
        WarningMessage("snort_mitigator: failed to open /dev/null: %s; "
            "script notifications will not redirect stdin\n", strerror(errno));
    }

    int fds[SOCKETPAIR_FDS];
#ifdef SOCK_CLOEXEC
    if ( socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) < 0 )
#else
    if ( socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0 )
#endif
    {
        WarningMessage("snort_mitigator: socketpair failed: %s\n", strerror(errno));
        if ( s_devnull_fd >= 0 )
        {
            close(s_devnull_fd);
            s_devnull_fd = -1;
        }
        return false;
    }

    ThreadArgs* targs = new ThreadArgs{fds[1], tokens};

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);

    int rc = pthread_create(&s_thread_id, &attr, thread_entry, targs);
    pthread_attr_destroy(&attr);

    if ( rc != 0 )
    {
        close(fds[0]);
        close(fds[1]);
        delete targs;
        if ( s_devnull_fd >= 0 )
        {
            close(s_devnull_fd);
            s_devnull_fd = -1;
        }
        WarningMessage("snort_mitigator: pthread_create failed: %s\n", strerror(rc));
        return false;
    }

    s_socket_fd = fds[0];

    LogMessage("snort_mitigator: started thread (tid %lu), script %s\n",
        (unsigned long)s_thread_id, tokens[0].c_str());

    return true;
}

void mitigator_exec_set_script(const std::string& value)
{
    s_exec_value = value;
}

void mitigator_exec_set_mode(MitigatorExecMode mode)
{
    s_exec_mode = mode;
}

bool mitigator_exec_configured()
{
    return !s_exec_value.empty();
}

bool mitigator_exec_start()
{
    if ( s_exec_value.empty() )
        return false;

    if ( s_child_pid > 0 or s_thread_id != 0 )
        return true;

    if ( s_exec_mode == MitigatorExecMode::PROCESS )
        return fork_child();
    else
    {
        s_deferred_start = true;
        return true;
    }
}

namespace snort
{

void mitigator_exec_post_daemonize()
{
    if ( !s_deferred_start )
        return;

    s_deferred_start = false;

    if ( s_exec_mode == MitigatorExecMode::THREAD )
    {
        if ( !start_thread() and mitigator_exec_configured() )
            WarningMessage("mitigator: failed to start executor thread after daemonization\n");
    }
}

}

void mitigator_exec_notify(uint32_t pid)
{
    if ( s_child_pid <= 0 and s_thread_id == 0 )
        return;

    char buf[16];
    int len = snprintf(buf, sizeof(buf), "%u\n", pid);
    ssize_t rc = send(s_socket_fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);

    if ( rc < 0 and errno != EAGAIN and errno != EWOULDBLOCK and errno != EINTR )
    {
        const char* mode_str = s_child_pid > 0 ? "child process" : "thread";
        WarningMessage("snort_mitigator: notification failed, "
            "%s may have exited; disabling exec notifications\n", mode_str);
        close(s_socket_fd);
        s_socket_fd = -1;
        s_child_pid = 0;
        s_thread_id = 0;
    }
}

void mitigator_exec_shutdown()
{
    if ( s_socket_fd >= 0 )
    {
        close(s_socket_fd);
        s_socket_fd = -1;
    }

    s_child_pid = 0;
    s_thread_id = 0;
}
