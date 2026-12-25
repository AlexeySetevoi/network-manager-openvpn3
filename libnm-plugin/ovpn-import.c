/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Import of OpenVPN profiles.
 *
 * openvpn3 needs a self-contained profile, so every file referenced by the
 * profile is inlined.  Credentials are taken out of the profile and stored
 * in the connection instead: the username as data, the password as secret.
 * The profile itself is a secret too: it carries the private key.
 */

#include "ovpn-import.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* For the profile and for each file it references. */
#define MAX_FILE_SIZE (1024 * 1024)

static const char *const file_directives[] = {
    "ca", "cert", "key", "extra-certs", "tls-auth", "tls-crypt", "tls-crypt-v2", "crl-verify", NULL,
};

void
openvpn3_profile_free(Openvpn3Profile *p)
{
    if (!p)
        return;
    g_free(p->config);
    g_free(p->username);
    g_free(p->password);
    g_free(p->remote);
    g_free(p);
}

/* Splits a directive line into words like OpenVPN: quotes, and backslash
 * escapes outside single quotes. */
static char **
split_words(const char *line)
{
    GPtrArray *words = g_ptr_array_new();
    const char *s   = line;

    while (*s) {
        GString *w;

        while (g_ascii_isspace(*s))
            s++;
        if (!*s || *s == '#' || *s == ';')
            break;
        w = g_string_new(NULL);
        while (*s && !g_ascii_isspace(*s)) {
            if (*s == '"' || *s == '\'') {
                char q = *s++;
                while (*s && *s != q) {
                    if (q == '"' && *s == '\\' && s[1])
                        s++;
                    g_string_append_c(w, *s++);
                }
                if (*s)
                    s++;
            } else {
                if (*s == '\\' && s[1])
                    s++;
                g_string_append_c(w, *s++);
            }
        }
        g_ptr_array_add(words, g_string_free(w, FALSE));
    }
    g_ptr_array_add(words, NULL);
    return (char **) g_ptr_array_free(words, FALSE);
}

static void
set_invalid(GError **error, const char *message)
{
    g_set_error_literal(error, NM_CONNECTION_ERROR, NM_CONNECTION_ERROR_INVALID_PROPERTY, message);
}

static void
set_unreadable(GError **error, const char *path, const char *reason)
{
    g_autofree char *name = g_filename_display_name(path);

    g_set_error(error, NM_CONNECTION_ERROR, NM_CONNECTION_ERROR_INVALID_PROPERTY, "Cannot read file %s: %s", name,
                reason);
}

/* A profile may name any path: never blocks on a FIFO or reads a device. */
static char *
read_file(const char *path, gsize *len, GError **error)
{
    g_autofree char *buf = NULL;
    struct stat st;
    FILE *f;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);

    if (fd < 0) {
        set_unreadable(error, path, g_strerror(errno));
        return NULL;
    }
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
        set_unreadable(error, path, "not a regular file");
        close(fd);
        return NULL;
    }
    f    = fdopen(fd, "r");
    buf  = g_malloc(MAX_FILE_SIZE + 1);
    *len = fread(buf, 1, MAX_FILE_SIZE + 1, f);
    if (ferror(f) || *len > MAX_FILE_SIZE) {
        set_unreadable(error, path, ferror(f) ? g_strerror(errno) : "larger than 1 MiB");
        fclose(f);
        return NULL;
    }
    fclose(f);
    buf[*len] = '\0';
    return g_steal_pointer(&buf);
}

/* The same for text, without the byte order mark Windows editors add. */
static char *
read_text(const char *path, GError **error)
{
    gsize len;
    g_autofree char *text = read_file(path, &len, error);

    if (!text)
        return NULL;
    if (!g_utf8_validate(text, len, NULL)) {
        set_unreadable(error, path, "not UTF-8 text");
        return NULL;
    }
    return g_strdup(g_str_has_prefix(text, "\xef\xbb\xbf") ? text + 3 : text);
}

/* The first line of this file goes to the server as the username.  Only take
 * a file from the profile's directory: a profile from someone else must not
 * pick one of the user's own files. */
static char *
read_credentials(const char *base_dir, const char *ref, GError **error)
{
    g_autofree char *path = g_build_filename(base_dir, ref, NULL);
    char dir[PATH_MAX], real[PATH_MAX];
    gboolean outside = g_path_is_absolute(ref);

    if (!outside) {
        if (!realpath(base_dir, dir) || !realpath(path, real)) {
            set_unreadable(error, path, g_strerror(errno));
            return NULL;
        }
        outside = !g_str_has_prefix(real, dir) || (real[strlen(dir)] != '/' && !g_str_equal(dir, "/"));
    }
    if (outside) {
        g_set_error(error, NM_CONNECTION_ERROR, NM_CONNECTION_ERROR_INVALID_PROPERTY,
                    "auth-user-pass %s: the file has to be in the profile's directory, named by a relative path; "
                    "put it next to the profile and use only its name",
                    ref);
        return NULL;
    }
    return read_text(real, error);
}

static gboolean
append_file(GString *out, const char *tag, const char *path, const char *contents, GError **error)
{
    g_auto(GStrv) lines  = g_strsplit(contents, "\n", -1);
    g_autofree char *end = g_strdup_printf("</%s>", tag);

    /* What follows would become directives of the profile. */
    for (char **l = lines; *l; l++) {
        if (g_str_equal(g_strstrip(*l), end)) {
            g_autofree char *reason = g_strdup_printf("it contains %s", end);

            set_unreadable(error, path, reason);
            return FALSE;
        }
    }
    g_string_append_printf(out, "<%s>\n%s%s%s\n", tag, contents, g_str_has_suffix(contents, "\n") ? "" : "\n", end);
    return TRUE;
}

/* PEM line width: openvpn3 limits the length of a line. */
static char *
base64_lines(const char *raw, gsize len)
{
    g_autofree char *b64 = g_base64_encode((const guchar *) raw, len);
    GString *out         = g_string_new(NULL);

    for (gsize i = 0, n = strlen(b64); i < n; i += 64)
        g_string_append_printf(out, "%.64s\n", b64 + i);
    return g_string_free(out, FALSE);
}

static gboolean
is_encrypted_key(const char *text)
{
    return strstr(text, "ENCRYPTED PRIVATE KEY") || strstr(text, "Proc-Type: 4,ENCRYPTED");
}

/* Username and password from the first two lines, spaces included. */
static void
take_credentials(Openvpn3Profile *p, const char *text)
{
    g_auto(GStrv) lines = g_strsplit(text, "\n", 3);
    char **values[]     = { &p->username, &p->password };

    for (guint i = 0; i < 2; i++) {
        const char *line = i < g_strv_length(lines) ? lines[i] : "";
        gsize len        = strlen(line);

        if (len && line[len - 1] == '\r')
            len--;
        g_free(*values[i]);
        *values[i] = len ? g_strndup(line, len) : NULL;
    }
}

/* Normalizes profile text; file references are resolved against @base_dir. */
static Openvpn3Profile *
openvpn3_profile_parse(const char *text, const char *base_dir, GError **error)
{
    g_autoptr(Openvpn3Profile) p  = g_new0(Openvpn3Profile, 1);
    g_autoptr(GString) out        = g_string_new(NULL);
    g_autoptr(GString) creds      = NULL;
    g_auto(GStrv) lines           = g_strsplit(text, "\n", -1);
    g_autofree char *inline_tag   = NULL;
    gboolean wrote_auth_user_pass = FALSE;
    gboolean has_client           = FALSE;
    gboolean has_tls_client       = FALSE;
    gboolean has_pull             = FALSE;
    gboolean in_connection        = FALSE;

    for (char **l = lines; *l; l++) {
        g_autofree char *line = g_strstrip(g_strdup(*l));
        g_auto(GStrv) words   = NULL;
        const char *name;
        const char *file;
        gboolean is_tag;

        /* The empty piece after the final newline is not a line. */
        if (!l[1] && !**l)
            break;
        /* Tolerate CRLF files: g_strstrip removed the \r above. */
        if (inline_tag) {
            g_autofree char *end = g_strdup_printf("</%s>", inline_tag);
            if (g_str_equal(line, end)) {
                if (creds) {
                    take_credentials(p, creds->str);
                    g_string_free(g_steal_pointer(&creds), TRUE);
                } else {
                    g_string_append_printf(out, "%s\n", line);
                }
                g_clear_pointer(&inline_tag, g_free);
            } else if (creds) {
                g_string_append_printf(creds, "%s\n", *l);
            } else {
                if (g_str_equal(inline_tag, "key") && is_encrypted_key(line))
                    p->needs_cert_pass = TRUE;
                g_string_append_printf(out, "%s\n", g_strchomp(*l));
            }
            continue;
        }

        words = split_words(line);
        name  = words[0] ? words[0] : "";
        if (g_str_equal(name, "remote") && words[1] && !p->remote)
            p->remote = g_strdup(words[1]);
        /* A <connection> block holds directives, openvpn3 takes only the
         * remote from it; nothing inside is inlined. */
        if (in_connection) {
            if (g_str_equal(name, "auth-user-pass") || g_str_equal(name, "<auth-user-pass>")) {
                set_invalid(error, "auth-user-pass inside a <connection> block has no effect: "
                                   "move it out of the block");
                return NULL;
            }
            if (g_str_equal(line, "</connection>"))
                in_connection = FALSE;
        }
        if (in_connection || !*name) {
            g_string_append_printf(out, "%s\n", line);
            continue;
        }

        is_tag = name[0] == '<' && name[1] != '/' && strlen(name) > 2 && g_str_has_suffix(name, ">") && !words[1];
        if (g_str_equal(name, "<connection>") && is_tag) {
            in_connection = TRUE;
        } else if (is_tag) {
            inline_tag = g_strndup(name + 1, strlen(name) - 2);
            if (g_str_equal(inline_tag, "auth-user-pass")) {
                creds              = g_string_new(NULL);
                p->needs_user_pass = TRUE;
                continue;
            }
            if (g_str_equal(inline_tag, "pkcs12"))
                p->needs_cert_pass = TRUE;
        }
        if (is_tag) {
            /* Without a comment after it. */
            g_string_append_printf(out, "%s\n", name);
            continue;
        }

        if (g_str_equal(name, "client"))
            has_client = TRUE;
        else if (g_str_equal(name, "tls-client"))
            has_tls_client = TRUE;
        else if (g_str_equal(name, "pull"))
            has_pull = TRUE;

        /* "[inline]" only announces the block. */
        file = words[1] && !g_str_equal(words[1], "[inline]") ? words[1] : NULL;

        if (g_str_equal(name, "auth-user-pass")) {
            p->needs_user_pass = TRUE;
            if (file) {
                g_autofree char *contents = read_credentials(base_dir, file, error);
                if (!contents)
                    return NULL;
                take_credentials(p, contents);
            }
            if (!wrote_auth_user_pass)
                g_string_append(out, "auth-user-pass\n");
            wrote_auth_user_pass = TRUE;
            continue;
        }
        if (words[1] && (g_str_equal(name, "pkcs12") || g_strv_contains(file_directives, name))
            && !(g_str_equal(name, "crl-verify") && words[2] && g_str_equal(words[2], "dir"))) {
            if (file) {
                g_autofree char *path = g_path_is_absolute(file) ? g_strdup(file)
                                                                 : g_build_filename(base_dir, file, NULL);
                g_autofree char *contents = NULL;

                if (g_str_equal(name, "pkcs12")) {
                    /* openvpn3 cannot read PKCS#12; the service converts the
                     * bundle when connecting, so keep it inline as base64. */
                    gsize len;
                    g_autofree char *raw = read_file(path, &len, error);
                    if (!raw)
                        return NULL;
                    contents           = base64_lines(raw, len);
                    p->needs_cert_pass = TRUE;
                } else {
                    contents = read_text(path, error);
                    if (!contents)
                        return NULL;
                    if (g_str_equal(name, "key") && is_encrypted_key(contents))
                        p->needs_cert_pass = TRUE;
                }
                if (!append_file(out, name, path, contents, error))
                    return NULL;
            }
            if (g_str_equal(name, "tls-auth") && words[2])
                g_string_append_printf(out, "key-direction %s\n", words[2]);
            continue;
        }
        g_string_append_printf(out, "%s\n", line);
    }

    if (inline_tag || in_connection) {
        g_set_error(error, NM_CONNECTION_ERROR, NM_CONNECTION_ERROR_INVALID_PROPERTY,
                    "Unterminated <%s> block in the profile", inline_tag ? inline_tag : "connection");
        return NULL;
    }
    if (!(has_client || (has_tls_client && has_pull)) || !p->remote) {
        set_invalid(error, "Not an OpenVPN client profile (no 'client' or 'remote' directive)");
        return NULL;
    }
    /* The inline credentials block was dropped, keep openvpn3 asking for them. */
    if (p->needs_user_pass && !wrote_auth_user_pass)
        g_string_append(out, "auth-user-pass\n");

    p->config = g_string_free(g_steal_pointer(&out), FALSE);
    return g_steal_pointer(&p);
}

Openvpn3Profile *
openvpn3_profile_load(const char *path, GError **error)
{
    g_autofree char *text = read_text(path, error);
    g_autofree char *dir  = g_path_get_dirname(path);

    return text ? openvpn3_profile_parse(text, dir, error) : NULL;
}

NMConnection *
openvpn3_connection_from_profile(Openvpn3Profile *p, const char *id)
{
    NMConnection *con     = nm_simple_connection_new();
    NMSetting    *s_con   = nm_setting_connection_new();
    NMSetting    *s_vpn   = nm_setting_vpn_new();
    g_autofree char *uuid = nm_utils_uuid_generate();

    g_object_set(s_con,
                 NM_SETTING_CONNECTION_ID, id,
                 NM_SETTING_CONNECTION_UUID, uuid,
                 NM_SETTING_CONNECTION_TYPE, NM_SETTING_VPN_SETTING_NAME,
                 NULL);
    nm_connection_add_setting(con, s_con);

    g_object_set(s_vpn, NM_SETTING_VPN_SERVICE_TYPE, OPENVPN3_SERVICE_TYPE, NULL);
    /* System-owned: NetworkManager keeps it root-only and hands it to the
     * service itself, no agent needed. */
    openvpn3_setting_set_profile(NM_SETTING_VPN(s_vpn), p->config, NM_SETTING_SECRET_FLAG_NONE);
    if (p->username)
        nm_setting_vpn_add_data_item(NM_SETTING_VPN(s_vpn), OPENVPN3_KEY_USERNAME, p->username);
    if (p->needs_user_pass) {
        if (p->password) {
            /* The profile carried the password: keep it with the connection. */
            nm_setting_vpn_add_secret(NM_SETTING_VPN(s_vpn), OPENVPN3_KEY_PASSWORD, p->password);
            nm_setting_set_secret_flags(s_vpn, OPENVPN3_KEY_PASSWORD, NM_SETTING_SECRET_FLAG_NONE, NULL);
        } else {
            nm_setting_set_secret_flags(s_vpn, OPENVPN3_KEY_PASSWORD, NM_SETTING_SECRET_FLAG_AGENT_OWNED, NULL);
        }
        /* One-time codes are asked for on every connect and never stored;
         * secret agents only ask for secrets flagged this way. */
        nm_setting_set_secret_flags(s_vpn, OPENVPN3_KEY_CHALLENGE, NM_SETTING_SECRET_FLAG_NOT_SAVED, NULL);
    }
    if (p->needs_cert_pass)
        nm_setting_set_secret_flags(s_vpn, OPENVPN3_KEY_CERT_PASS, NM_SETTING_SECRET_FLAG_AGENT_OWNED, NULL);
    nm_connection_add_setting(con, s_vpn);

    nm_connection_add_setting(con, nm_setting_ip4_config_new());
    g_object_set(nm_connection_get_setting_ip4_config(con),
                 NM_SETTING_IP_CONFIG_METHOD, NM_SETTING_IP4_CONFIG_METHOD_AUTO, NULL);
    nm_connection_add_setting(con, nm_setting_ip6_config_new());
    g_object_set(nm_connection_get_setting_ip6_config(con),
                 NM_SETTING_IP_CONFIG_METHOD, NM_SETTING_IP6_CONFIG_METHOD_AUTO, NULL);
    return con;
}

char *
openvpn3_profile_remote(const char *config)
{
    g_autoptr(GError) error   = NULL;
    g_autoptr(Openvpn3Profile) p = openvpn3_profile_parse(config, "/nonexistent", &error);

    return p ? g_strdup(p->remote) : NULL;
}

gboolean
openvpn3_setting_profile_is_secret(NMSettingVpn *s_vpn)
{
    return s_vpn && nm_setting_vpn_get_data_item(s_vpn, OPENVPN3_KEY_PROFILE_FLAGS);
}

NMSettingSecretFlags
openvpn3_setting_get_profile_flags(NMSettingVpn *s_vpn)
{
    NMSettingSecretFlags flags = NM_SETTING_SECRET_FLAG_NONE;

    if (openvpn3_setting_profile_is_secret(s_vpn))
        nm_setting_get_secret_flags(NM_SETTING(s_vpn), OPENVPN3_KEY_PROFILE, &flags, NULL);
    return flags;
}

char *
openvpn3_setting_get_profile(NMSettingVpn *s_vpn)
{
    const char *b64;
    g_autofree guchar *raw = NULL;
    gsize len;

    if (!s_vpn)
        return NULL;
    /* With flags the profile is a secret; a data copy next to it is stale. */
    b64 = openvpn3_setting_profile_is_secret(s_vpn) ? nm_setting_vpn_get_secret(s_vpn, OPENVPN3_KEY_PROFILE)
                                                    : nm_setting_vpn_get_data_item(s_vpn, OPENVPN3_KEY_PROFILE);
    if (!b64)
        return NULL;
    raw = g_base64_decode(b64, &len);
    if (!raw || !g_utf8_validate((const char *) raw, len, NULL))
        return NULL;
    return g_strndup((const char *) raw, len);
}

void
openvpn3_setting_set_profile(NMSettingVpn *s_vpn, const char *profile, NMSettingSecretFlags flags)
{
    g_autofree char *b64    = g_base64_encode((const guchar *) profile, strlen(profile));
    g_autofree char *remote = openvpn3_profile_remote(profile);

    nm_setting_vpn_remove_data_item(s_vpn, OPENVPN3_KEY_PROFILE);
    nm_setting_vpn_add_secret(s_vpn, OPENVPN3_KEY_PROFILE, b64);
    nm_setting_set_secret_flags(NM_SETTING(s_vpn), OPENVPN3_KEY_PROFILE, flags, NULL);
    if (remote)
        nm_setting_vpn_add_data_item(s_vpn, OPENVPN3_KEY_REMOTE, remote);
    else
        nm_setting_vpn_remove_data_item(s_vpn, OPENVPN3_KEY_REMOTE);
}
