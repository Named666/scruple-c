#ifndef XSL_RPC_CLIENT_H
#define XSL_RPC_CLIENT_H
#include "json_view.h"

enum { XSL_RPC_HEADER_READ_LIMIT = 61 };

typedef enum {
    XSL_RPC_READ_INFO, XSL_RPC_READ_BLOCK_HEIGHT, XSL_RPC_READ_SEEN, XSL_RPC_READ_UTXOS, XSL_RPC_READ_TX,
    XSL_RPC_READ_PEERS, XSL_RPC_READ_MEMPOOL, XSL_RPC_READ_HEADERS, XSL_RPC_READ_BLOCK_HASH, XSL_RPC_READ_HISTORY,
    XSL_RPC_READ_UTXO_ANALYTICS, XSL_RPC_READ_MINER_DOMINANCE
} XslRpcReadMethod;

typedef struct {
    const char *loopback;    /* Numeric 127/8:PORT or [::1]:PORT. */
    const char *cookie_path; /* Private, owned, mode-0600 regular file. */
    int timeout_ms;          /* End-to-end network deadline, 1..60000. */
} XslRpcClient;

typedef struct {
    unsigned char *body; /* Owns result storage; discard with xsl_rpc_answer_free. */
    XslJsonView result;
} XslRpcAnswer;

typedef enum {
    XSL_RPC_CALL_OK, XSL_RPC_CALL_INVALID, XSL_RPC_CALL_COOKIE,
    XSL_RPC_CALL_UNREACHABLE, XSL_RPC_CALL_TIMEOUT, XSL_RPC_CALL_AUTH,
    XSL_RPC_CALL_RESPONSE, XSL_RPC_CALL_REJECTED, XSL_RPC_CALL_UNCERTAIN
} XslRpcCallResult;

/* No arbitrary method/params. Wallet queries take 0..1000 address hashes;
 * READ_TX and READ_BLOCK_HASH take one 64-hex selector. Height selects an
 * active block for READ_BLOCK_HEIGHT, or gives the bounded READ_HEADERS count
 * (1..XSL_RPC_HEADER_READ_LIMIT) or read-only READ_HISTORY page size (1..21, offset 0).
 * History requires at least one address. PEERS, MEMPOOL and both analytics reads take no arguments. */
XslRpcCallResult xsl_rpc_client_read(const XslRpcClient *, XslRpcReadMethod, uint64_t height,
                                     const char *const hashes[], size_t count, XslRpcAnswer *);
/* Deliver exact, already-signed hex once, only to an authenticated loopback
 * RPC. The caller must independently bind the endpoint to the intended
 * network, approve the spend and safely reserve the inputs. Do not retry
 * UNCERTAIN automatically: the node may already have accepted the tx.
 * No id/shape/size/fee/relay-policy mismatch is reported as success. */
XslRpcCallResult xsl_rpc_client_submit_tx(const XslRpcClient *, const char *hex,
                                         const char *expected_txid, uint64_t expected_fee,
                                         int fast_fluff);
/* One caller-owned, fixed credential across the lookup/submit sequence.
 * A replacement node cannot silently inherit a new cookie from disk. The
 * caller still trusts this local endpoint, and must not share its cookie
 * with nodes on other networks. The client configuration is borrowed. */
typedef struct XslRpcPin XslRpcPin;
XslRpcCallResult xsl_rpc_pin(const XslRpcClient *, XslRpcPin **);
void xsl_rpc_unpin(XslRpcPin *);
XslRpcCallResult xsl_rpc_pinned_read(const XslRpcPin *, XslRpcReadMethod, uint64_t,
                                   const char *const [], size_t, XslRpcAnswer *);
/* Bounded confirmed history pagination. The wallet layer, not RPC, must
 * hold the wallet key set and active tip fixed across nonzero offsets. */
XslRpcCallResult xsl_rpc_pinned_history_page(const XslRpcPin *, uint64_t offset, uint64_t limit,
    const char *const hashes[], size_t count, XslRpcAnswer *);
/* Private desktop preparation only. This is not in the WebView allowlist.
 * Accepts a canonical devnet Bech32m address; caller validates node and reply. */
XslRpcCallResult xsl_rpc_pinned_devnet_template(const XslRpcPin *, const char *, XslRpcAnswer *);
/* Deliver one reviewed devnet block. Caller binds the node to devnet and
 * validates exact active membership; a reply is not proof of an active block. */
XslRpcCallResult xsl_rpc_pinned_devnet_submit_block(const XslRpcPin *, const uint8_t *, size_t,
                                                   XslRpcAnswer *);
XslRpcCallResult xsl_rpc_pinned_submit(const XslRpcPin *, const char *, const char *,
                                     uint64_t, int);
void xsl_rpc_answer_free(XslRpcAnswer *);
const char *xsl_rpc_call_error(XslRpcCallResult);
int xsl_rpc_client_hash(const char *);
#endif
