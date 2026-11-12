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

#include "log/messages.h"

using namespace snort;

static std::string s_script_path;
static int s_socket_fd = -1;
static pid_t s_child_pid = 0;

// The child process loop: wait for a byte on the socket, then fork+exec the script.
static void child_loop(int sock_fd, const char* script_path)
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
            script_path, buf);

        pid_t script_pid = fork();
        if ( script_pid < 0 )
        {
            fprintf(stderr, "snort_mitigator: fork failed for script: %s\n", strerror(errno));
            continue;
        }

        if ( script_pid == 0 )
        {
            close(sock_fd);
            execl(script_path, script_path, buf, nullptr);
            fprintf(stderr, "snort_mitigator: execl failed: %s\n", strerror(errno));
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
    if ( s_script_path.empty() )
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

        child_loop(fds[1], s_script_path.c_str());
        _exit(0);
    }

    close(fds[1]);
    s_socket_fd = fds[0];
    s_child_pid = pid;

    LogMessage("snort_mitigator: started child process PID %d, script %s\n",
        s_child_pid, s_script_path.c_str());

    return true;
}

void mitigator_exec_set_script(const std::string& path)
{
    s_script_path = path;
}

bool mitigator_exec_start()
{
    if ( s_script_path.empty() )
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
    send(s_socket_fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);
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
