# Isolated installation

Use a compatible Linux x86-64 CPU and the three files named in assets.sha256. Set HERE to the absolute path of this directory and ASSETS to the private download directory. Obtain the manifest from a trusted release. Run in an empty private directory with no existing stores.

    umask 077
    export AUG_READONLY_GATE=1
    (cd "$ASSETS" && sha256sum --strict -c "$HERE/assets.sha256")
    auglang build "$HERE/verify.aug" -o verify
    ./verify "$ASSETS"
    mkdir -m700 evaluation
    cd evaluation
    install -m700 "$ASSETS"/{augmemd,augctl-aug,augmem-import} .
    mkdir -m700 mcp-fixture
    export AUGMEM_BIND_HOST=localhost

Use Bash for the commands above. The verification helper requires AugLang 3.0.0. The native programs require only libc. The gate does not prevent local writes to a selected fixture.

Create mcp-fixture/scopes with mode 0600. Use one newline-terminated row per scope. Separate the lowercase SHA-256 digest of a unique private 32 to 256 byte ASCII bearer token, tenant, project and the literal word local with vertical bars. Never publish credentials, scope registries or stores.

    ./augctl-aug init
    ./augctl-aug audit
    ./augmemd serve 0 10

The server prints its ephemeral port. Use authenticated POST requests at /mcp. This example exits after ten connections. Keep plaintext HTTP local. Only localhost or an unset or empty bind setting is accepted. Leave synthetic seeding disabled.

For optional import before serving, use ./augmem-import jsonl demo red records.jsonl on an empty configured demo/red scope. Supply a private, single-link, read-only flat JSONL file with id, tenant, project_id, namespace, type, ts and content. Use nondecreasing Unix timestamps and at most 4096 content bytes per row. Audit afterwards. Never point this exercise at a live store.

To withdraw, stop the test process and retire the isolated directory. No existing service or package needs changing.
