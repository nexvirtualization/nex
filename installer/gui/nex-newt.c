/* SPDX-License-Identifier: AGPL-3.0-only */
/* Included into cdebconf's newt frontend (newt.c) by installer/build-gui.sh.
 * After a failed step Debian Installer reports the failure and opens its component menu.
 * Choosing another component could skip required partitioning, and neither screen is part
 * of Nex setup, so the text frontend stops on one screen with the end of the installer log,
 * as the graphical frontend does. */

#define NEX_LOG_TAIL 16384

/* The last rows lines of syslog, cut to cols columns: syslog records the failing step last,
 * so its cause is on screen without scrolling. */
static const char *nex_newt_log_tail(int cols, int rows)
{
    static char raw[NEX_LOG_TAIL];
    static char wrapped[2 * NEX_LOG_TAIL + 1];
    FILE *log = fopen("/var/log/syslog", "r");
    size_t length = 0, out = 0, i;
    int column = 0;
    char *start;

    if (log != NULL) {
        if (fseek(log, -NEX_LOG_TAIL, SEEK_END) != 0)
            rewind(log);
        length = fread(raw, 1, sizeof raw, log);
        fclose(log);
    }
    for (i = 0; i < length; i++) {
        if (raw[i] == '\n' || column == cols) {
            wrapped[out++] = '\n';
            column = 0;
            if (raw[i] == '\n')
                continue;
        }
        wrapped[out++] = raw[i] == '\t' ? ' ' : raw[i];
        column++;
    }
    while (out > 0 && wrapped[out - 1] == '\n')
        out--;
    wrapped[out] = '\0';
    start = wrapped + out;
    while (start > wrapped && !(start[-1] == '\n' && --rows == 0))
        start--;
    return start;
}

/* Never returns: no later step may run, so the operator restarts the machine. */
static void nex_newt_install_stopped(void)
{
    newtComponent form, message, log;
    int width = 80, height = 24, win_width, win_height, log_rows;

    cdebconf_newt_setup();
    newtGetScreenSize(&width, &height);
    win_width = width - 4;
    win_height = height - 4;
    log_rows = win_height - 6;
    cdebconf_newt_create_window(win_width, win_height, "Installation needs attention", NULL);
    form = cdebconf_newt_create_form(NULL);
    message = newtTextbox(1, 1, win_width - 2, 3, NEWT_FLAG_WRAP);
    newtTextboxSetText(message, "A required installation step could not complete. Check the installer log below, "
        "then restart setup after correcting the cause. No later step will run.");
    log = newtTextbox(1, 5, win_width - 2, log_rows, 0);
    newtTextboxSetText(log, nex_newt_log_tail(win_width - 2, log_rows));
    newtFormAddComponents(form, message, log, NULL);
    newtPushHelpLine("Installation stopped. Restart the machine to run setup again.");
    newtDrawForm(form);
    newtRefresh();
    for (;;)
        pause();
}

