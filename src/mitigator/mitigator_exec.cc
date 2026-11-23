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

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <vector>

#include "log/messages.h"

using namespace snort;

static std::string s_exec_value;
static int s_socket_fd = -1;
static pid_t s_child_pid = 0;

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

static void child_loop(int sock_fd, const std::vector<std::string>& tokens)
{
    fprintf(stderr, "snort_mitigator: child process started (PID %d)\n", getpid());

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

        fprintf(stderr, "snort_mitigator: received notification, executing %s (snort PID %s)\n",
            tokens[0].c_str(), buf);

        pid_t script_pid = fork();
        if ( script_pid < 0 )
        {
            fprintf(stderr, "snort_mitigator: fork failed for script: %s\n", strerror(errno));
            continue;
        }

        if ( script_pid == 0 )
        {
            fclose(fp);
            auto argv = build_argv(tokens, buf);
            execv(tokens[0].c_str(), argv.data());
            fprintf(stderr, "snort_mitigator: execv failed: %s\n", strerror(errno));
            _exit(127);
        }

        int status;
        waitpid(script_pid, &status, 0);

        if ( WIFEXITED(status) and WEXITSTATUS(status) != 0 )
            fprintf(stderr, "snort_mitigator: script exited with status %d\n", WEXITSTATUS(status));
        else if ( WIFSIGNALED(status) )
            fprintf(stderr, "snort_mitigator: script killed by signal %d\n", WTERMSIG(status));
    }

    fprintf(stderr, "snort_mitigator: child process exiting (PID %d)\n", getpid());
    fclose(fp);
}

static bool fork_child()
{
    auto tokens = parse_exec(s_exec_value);
    if ( tokens.empty() or tokens[0].empty() )
        return false;

    int fds[2];
    if ( socketpair(AF_UNIX, SOCK_STREAM, 0, fds) < 0 )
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

        child_loop(fds[1], tokens);
        _exit(0);
    }

    close(fds[1]);
    s_socket_fd = fds[0];
    s_child_pid = pid;

    LogMessage("snort_mitigator: started child process PID %d, script %s\n",
        s_child_pid, tokens[0].c_str());

    return true;
}

void mitigator_exec_set_script(const std::string& value)
{
    s_exec_value = value;
}

bool mitigator_exec_configured()
{
    return !s_exec_value.empty();
}

bool mitigator_exec_start()
{
    if ( s_exec_value.empty() )
        return false;

    if ( s_child_pid > 0 )
        return true;

    return fork_child();
}

void mitigator_exec_notify(uint32_t pid)
{
    if ( s_child_pid <= 0 )
        return;

    char buf[16];
    int len = snprintf(buf, sizeof(buf), "%u\n", pid);
    ssize_t rc = send(s_socket_fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);

    if ( rc < 0 and errno != EAGAIN and errno != EWOULDBLOCK and errno != EINTR )
    {
        WarningMessage("snort_mitigator: notification failed, "
            "child process may have exited; disabling exec notifications\n");
        close(s_socket_fd);
        s_socket_fd = -1;
        s_child_pid = 0;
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
}
