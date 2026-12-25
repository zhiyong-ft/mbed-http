/*
 * The server's certificate must be for the server we asked for. Without a name set, mbed TLS checks only that a trusted
 * authority issued the certificate, so any site's certificate from the same public authority was accepted.
 *
 * Templates on the socket type, so the PC tests run them on a plain mbed TLS context. TlsSocket: TLSSocket, or anything
 * with set_hostname(), get_ssl_context() and connect().
 */
#ifndef _MBED_HTTP_TLS_SERVER_NAME_H_
#define _MBED_HTTP_TLS_SERVER_NAME_H_

#include <string.h>
#include "mbedtls/version.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

// Results next to the NSAPI ones (-3001 and below), as -2100 in http_request_base.h
#define TLS_ERROR_SERVER_NAME_MISMATCH      -2110   // valid certificate, but for another server
#define TLS_ERROR_SERVER_NAME_NOT_SET       -2111   // the name could not be set (none given, too long, no memory)

// A server given as an IPv4 address (digits and dots) has no name to check, so it is refused, unless a development build
// allows it at startup: tlsAllowIpServers() = true. A server given by name is always checked.
inline bool &tlsAllowIpServers()
{
    static bool allow = false;
    return allow;
}

// The name the handshake will check, NULL if none
static inline const char *tlsNameSet(mbedtls_ssl_context *ssl)
{
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
    return mbedtls_ssl_get_hostname(ssl);
#else
    return ssl->hostname;
#endif
}

static inline bool tlsHostIsIpv4(const char *host)
{
    return host != NULL && host[0] != '\0' && host[strspn(host, "0123456789.")] == '\0';
}

// Connects only with the server name in place, and never without the check: set_hostname() returns nothing, so the name
// is read back. Call right before the first connect of a socket.
// TLS version of the last connection made, for the debug console
inline const char *&tlsLastVersion()
{
    static const char *version = "none";
    return version;
}

template <typename TlsSocket, typename Address>
int tlsConnectToServer(TlsSocket *socket, const char *host, const Address &address)
{
    if (host == NULL || host[0] == '\0') {
        return TLS_ERROR_SERVER_NAME_NOT_SET;
    }
    if (tlsAllowIpServers() && tlsHostIsIpv4(host)) {
        socket->set_hostname(NULL);     // newer mbed TLS refuses to connect unless told that there is no name
        return socket->connect(address);
    }
    socket->set_hostname(host);
    const char *nameSet = tlsNameSet(socket->get_ssl_context());
    if (nameSet == NULL || strcmp(nameSet, host) != 0) {
        return TLS_ERROR_SERVER_NAME_NOT_SET;
    }

    int ret = socket->connect(address);
    if (ret != 0) {
        // 0xFFFFFFFF: the handshake never got to the certificate
        uint32_t flags = mbedtls_ssl_get_verify_result(socket->get_ssl_context());
        if (flags != 0xFFFFFFFF && (flags & MBEDTLS_X509_BADCERT_CN_MISMATCH)) {
            return TLS_ERROR_SERVER_NAME_MISMATCH;
        }
    } else {
        tlsLastVersion() = mbedtls_ssl_get_version(socket->get_ssl_context());
    }
    return ret;
}

// Added to the log line of a failed connection; empty for every other error
static inline const char *tlsServerNameErrorText(int error)
{
    return error == TLS_ERROR_SERVER_NAME_MISMATCH ? " (certificate is for another server)"
         : error == TLS_ERROR_SERVER_NAME_NOT_SET ? " (server name not set)" : "";
}

#endif // _MBED_HTTP_TLS_SERVER_NAME_H_
