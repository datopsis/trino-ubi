#!/usr/bin/env bash
set -Eeuo pipefail
export LC_ALL=C
umask 0027
fail() { printf 'trino-entrypoint: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || fail 'refusing root; run as UID 10001'
[[ $# == 0 ]] || fail 'arguments are not supported; mount configuration at /etc/trino'
[[ -z ${JAVA_TOOL_OPTIONS:-}${JDK_JAVA_OPTIONS:-}${_JAVA_OPTIONS:-} ]] || fail 'Java option environment overrides are forbidden'
case ${TRINO_UBI_ALLOW_INSECURE:-false} in true|false) ;; *) fail 'TRINO_UBI_ALLOW_INSECURE must be true or false' ;; esac
ingress=${TRINO_UBI_INGRESS-direct}
case $ingress in direct|loopback-proxy) ;; *) fail 'TRINO_UBI_INGRESS must be direct or loopback-proxy' ;; esac
heap=${TRINO_HEAP_SIZE:-1G}
[[ $heap =~ ^[1-9][0-9]*[MG]$ ]] || fail 'TRINO_HEAP_SIZE must be an integer followed by M or G'

# Deliberately restricted Java-properties syntax: no escapes, continuations,
# interpolation or duplicate keys. Catalog values alone permit Trino ENV references.
# This keeps guard and JVM interpretations equal for entrypoint-owned settings.
declare -A config node auth
read_properties() {
    local file=$1 mode=${3:-strict} line key value checked_value
    local env_reference='\$\{ENV:[^{}]+\}'
    local -n properties=$2
    [[ -s $file && -r $file ]] || fail "missing or unreadable configuration: $file"
    [[ ! -w $file ]] || fail "configuration must be read-only: $file"
    while IFS= read -r line || [[ -n $line ]]; do
        [[ -z $line || $line == \#* ]] && continue
        [[ $line =~ ^([a-zA-Z0-9_.-]+)=(.*)$ ]] || fail "invalid key=value configuration: $file"
        key=${BASH_REMATCH[1]}; value=${BASH_REMATCH[2]}
        checked_value=$value
        if [[ $mode == catalog ]]; then
            # Trino resolves catalog ENV references. Inspect keys without
            # expanding values or reading secrets into the guard environment.
            while [[ $checked_value =~ $env_reference ]]; do
                checked_value=${checked_value/"${BASH_REMATCH[0]}"/}
            done
        fi
        [[ $value != *\\* && $checked_value != *"\${"* && $value != *[[:cntrl:]]* ]] || fail "unsupported escape or interpolation: $file ($key)"
        [[ ! -v properties[$key] ]] || fail "duplicate property: $file ($key)"
        # Nameref targets a declared associative array, not an arithmetic index.
        # shellcheck disable=SC2004
        properties[$key]=$value
    done < "$file"
}
read_properties /etc/trino/config.properties config
read_properties /etc/trino/node.properties node
[[ -r /etc/trino/log.properties ]] || fail 'missing /etc/trino/log.properties'
[[ ${node[node.data-dir]:-} == /var/lib/trino ]] || fail 'node.data-dir must be /var/lib/trino'
[[ -n ${node[node.environment]:-} && -n ${node[node.id]:-} ]] || fail 'node.environment and node.id are required'
[[ ${config[coordinator]:-} == true && ${config[node-scheduler.include-coordinator]:-} == true ]] || fail 'first increment requires coordinator=true and node-scheduler.include-coordinator=true'
for key in http-server.http.port http-server.https.port; do
    port=${config[$key]:-}
    [[ -z $port ]] && continue
    if [[ ! $port =~ ^[0-9]{4,5}$ ]] || ((10#$port < 1024 || 10#$port > 65535)); then
        fail "$key must be an unprivileged port"
    fi
done
node_options=()
for key in "${!node[@]}"; do
    [[ $key == node.* ]] || fail "node.properties permits only node.* keys"
    node_options+=("-D$key=${node[$key]}")
done
# All mutable state is explicit. Missing mounts fail before starting Java.
for path in /var/lib/trino /tmp/trino; do
    [[ -d $path ]] || fail "missing writable path: $path"
    ( : > "$path/.write-probe" ) 2>/dev/null || fail "mount a writable volume or tmpfs at $path"
    rm "$path/.write-probe"
done
secret_file() {
    local file=$1 mode
    [[ $file == /* && -s $file && -r $file && ! -w $file ]] || fail "missing or non-read-only secret file: $file"
    mode=$(stat -c '%a' "$file")
    (( (8#$mode & 7) == 0 )) || fail "secret file must not be world-accessible: $file"
}
# Airlift 451 uses node.bind-ip for BOTH listeners. Keep internal TLS on a
# separate loopback port, leaving nginx's 8443 free in the shared namespace.
ingress_options=()
if [[ $ingress == loopback-proxy ]]; then
    [[ ${TRINO_UBI_ALLOW_INSECURE:-false} == false ]] || fail 'loopback-proxy forbids the insecure test opt-out'
    [[ ${config[http-server.authentication.type]:-} == JWT ]] || fail 'loopback-proxy requires exactly JWT; password and mixed authentication are forbidden'
    [[ ${node[node.bind-ip]:-} == 127.0.0.1 && ${node[node.internal-address]:-} == 127.0.0.1 ]] || fail 'loopback-proxy requires node.bind-ip=127.0.0.1 and node.internal-address=127.0.0.1'
    [[ ! -v node[node.ip] ]] || fail 'loopback-proxy forbids legacy node.ip'
    for key in "${!config[@]}"; do
        [[ $key != node.* ]] || fail 'loopback-proxy requires node settings only in node.properties'
    done
    [[ ${config[http-server.http.enabled]:-} == true && ${config[http-server.https.enabled]:-} == true ]] || fail 'loopback-proxy requires HTTP and internal HTTPS enabled'
    [[ ${config[http-server.https.port]:-} == 8444 ]] || fail 'loopback-proxy requires internal HTTPS port 8444'
    [[ ${config[discovery.uri]:-} == https://127.0.0.1:8444 ]] || fail 'loopback-proxy requires discovery.uri=https://127.0.0.1:8444'
    [[ ${config[http-server.process-forwarded]:-} == true ]] || fail 'loopback-proxy requires http-server.process-forwarded=true'
    # TRUE selects InsecureAuthenticator, NOT JWT, on unforwarded HTTP in Trino
    # 484. Forwarded HTTPS selects JWT; other HTTP must fail with 403.
    [[ ${config[http-server.authentication.allow-insecure-over-http]:-false} == false ]] || fail 'insecure HTTP authentication is forbidden'
    port=${config[http-server.http.port]-8081}
    [[ $port =~ ^[1-9][0-9]{3,4}$ ]] || fail 'loopback-proxy HTTP port requires canonical decimal notation'
    [[ $port != 8443 && $port != 8444 ]] || fail 'loopback-proxy HTTP port conflicts with ingress or internal HTTPS'
    ingress_options+=("-Dhttp-server.http.port=$port")
fi
# The isolated-test exception waives login only; direct transport never falls back.
if [[ $ingress == direct ]]; then
    [[ ${config[http-server.http.enabled]:-} == false && ${config[http-server.https.enabled]:-} == true ]] || fail 'HTTPS enabled and HTTP disabled are required'
    [[ ${config[http-server.https.port]:-} == 8443 ]] || fail 'HTTPS port 8443 is required'
fi
[[ ${config[http-server.authentication.allow-insecure-over-http]:-false} == false ]] || fail 'insecure HTTP authentication is forbidden'
[[ ${config[internal-communication.https.required]:-} == true ]] || fail 'internal-communication.https.required=true is required'
[[ -n ${config[internal-communication.shared-secret]:-} ]] || fail 'internal-communication.shared-secret is required in read-only configuration'
[[ ${config[discovery.uri]:-} == https://* ]] || fail 'HTTPS discovery.uri is required'
secret_file /etc/trino/config.properties
secret_file "${config[http-server.https.keystore.path]:-missing-keystore}"
secret_file "${config[internal-communication.https.keystore.path]:-missing-internal-keystore}"
secret_file "${config[internal-communication.https.truststore.path]:-missing-internal-truststore}"
[[ -n ${node[node.internal-address]:-} ]] || fail 'explicit node.internal-address is required'

# An image-owned file, never forwarded to Trino's config parser. Exactly three
# supported fields; no free-form JVM options or secret environment overrides.
trust_options=()
if [[ -e /etc/trino/truststore.properties ]]; then
    declare -A trust
    secret_file /etc/trino/truststore.properties
    read_properties /etc/trino/truststore.properties trust
    [[ ${#trust[@]} == 3 && -v trust[path] && -v trust[type] && -v trust[password-file] ]] || fail 'truststore.properties requires only path, type and password-file'
    [[ ${trust[type]} == PKCS12 ]] || fail 'truststore type must be PKCS12'
    secret_file "${trust[path]}"
    secret_file "${trust[password-file]}"
    trust_password=$(cat "${trust[password-file]}")
    [[ $trust_password =~ ^[a-zA-Z0-9]{16,128}$ ]] || fail 'truststore password must be 16-128 alphanumeric characters'
    /opt/java/bin/keytool -list -storetype PKCS12 -keystore "${trust[path]}" \
        -storepass:file "${trust[password-file]}" >/dev/null 2>&1 || fail 'invalid PKCS12 truststore or password'
    trust_options+=("-Djavax.net.ssl.trustStore=${trust[path]}"
                    "-Djavax.net.ssl.trustStoreType=PKCS12"
                    "-Djavax.net.ssl.trustStorePassword=$trust_password")
fi
# JWT never uses the isolated-test opt-out, including alternate case and lists.
authentication_type=${config[http-server.authentication.type]:-}
if [[ ${TRINO_UBI_ALLOW_INSECURE:-false} != true || ${authentication_type^^} == *JWT* ]]; then
    case ${config[http-server.authentication.type]:-} in
        PASSWORD|JWT) ;;
        *) fail 'authentication required: configure exactly PASSWORD or JWT with TLS; mixed authentication is unsupported' ;;
    esac
    if [[ ${config[http-server.authentication.type]} == PASSWORD ]]; then
        read_properties /etc/trino/password-authenticator.properties auth
        [[ ${auth[password-authenticator.name]:-} == file ]] || fail 'first increment supports the file password authenticator'
        secret_file "${auth[file.password-file]:-missing-password-file}"
    else
        for key in required-issuer required-audience principal-field; do
            value=${config[http-server.authentication.jwt.$key]:-}
            [[ -n $value && $value != *[[:space:]]* ]] || fail "JWT requires nonempty http-server.authentication.jwt.$key without whitespace"
        done
        jwt_key=${config[http-server.authentication.jwt.key-file]:-}
        if [[ $jwt_key == https://* ]]; then
            [[ $jwt_key =~ ^https://[^/@?#[:space:]]+(/[^[:space:]#]*)?$ ]] || fail 'JWT key-file requires an HTTPS JWKS URL without credentials or fragment'
        else
            [[ $jwt_key == /* ]] || fail 'JWT key-file requires an HTTPS JWKS URL or absolute mounted key file'
            secret_file "$jwt_key"
        fi
    fi
else
    [[ ${#trust_options[@]} == 3 ]] || fail 'isolated HTTPS tests require truststore.properties'
    printf 'WARNING: isolated HTTPS test mode waives login; network isolation and authorization remain operator responsibilities.\n' >&2
fi
# shellcheck source=container/crypto-profile.sh
source /usr/local/lib/trino/crypto-profile.sh
crypto_profile
# Optional JVM-wide client identity. No password is ever an argument or exported.
client_options=()
if [[ -e /etc/trino/client-keystore.properties || -L /etc/trino/client-keystore.properties ]]; then
    private_mount() {
        local file=$1 mode
        [[ $file == /* && -f $file && ! -L $file && -s $file && -r $file && ! -w $file ]] || fail 'client keystore requires absolute, regular, nonempty, readable read-only files (no symlinks)'
        mode=$(stat -c '%a' "$file")
        (( (8#$mode & 077) == 0 )) || fail 'client keystore files must have owner-only permissions'
        [[ $(stat -c '%u' "$file") == "$EUID" ]] || fail 'client keystore files must be owned by the runtime UID'
    }
    [[ -f /etc/trino/client-keystore.properties && ! -L /etc/trino/client-keystore.properties ]] || fail 'client-keystore.properties must be a regular file, not a symlink'
    declare -A client
    secret_file /etc/trino/client-keystore.properties
    read_properties /etc/trino/client-keystore.properties client
    [[ ${#client[@]} == 3 && -v client[path] && -v client[type] && -v client[password-file] ]] || fail 'client-keystore.properties requires only path, type and password-file'
    [[ ${client[type]} == PKCS12 ]] || fail 'client keystore type must be PKCS12'
    store=${client[path]}
    password_file=${client[password-file]}
    private_mount "$store"
    private_mount "$password_file"
    # read -d NUL preserves trailing newlines and detects embedded NUL bytes.
    unset password
    password=''
    if IFS= read -r -d '' password < "$password_file"; then
        fail 'client keystore password must not contain NUL or line breaks'
    fi
    [[ -n $password && $password != *$'\n'* && $password != *$'\r'* ]] || fail 'client keystore password must be nonempty without line breaks'
    umask 0077
    client_dir=$(mktemp -d /tmp/trino/client-keystore.XXXXXXXX)
    trap 'rm -rf -- "$client_dir"' EXIT
    # Disable JKS compatibility: PKCS12 means PKCS12, not format autodetection.
    cat "$crypto_dir/security.properties" > "$client_dir/security.properties"
    printf 'keystore.type.compat=false\n' >> "$client_dir/security.properties"
    keytool=(/opt/java/bin/keytool "-J-Djava.security.properties=$client_dir/security.properties" -J-Duser.language=en -J-Duser.country=US -J-Duser.timezone=UTC)
    "${keytool[@]}" -list -v -storetype PKCS12 -keystore "$store" -storepass:file "$password_file" > "$client_dir/list" 2>/dev/null || fail 'client keystore: cannot load PKCS12 (invalid format or password)'
    # Check every certificate in every chain, not just the leaf or one alias.
    certificates=0
    private_key=false
    now=$(date +%s)
    while IFS= read -r line; do
        [[ $line != 'Entry type: PrivateKeyEntry' ]] || private_key=true
        if [[ $line =~ ^Valid\ from:\ (.*)\ until:\ (.*)$ ]]; then
            before=$(date -d "${BASH_REMATCH[1]}" +%s) || fail 'client keystore: cannot read certificate validity'
            after=$(date -d "${BASH_REMATCH[2]}" +%s) || fail 'client keystore: cannot read certificate validity'
            (( before <= now && now < after )) || fail 'client keystore contains an expired or not-yet-valid certificate'
            certificates=$((certificates + 1))
        fi
    done < "$client_dir/list"
    [[ $private_key == true ]] || fail 'client keystore requires a private key entry'
    (( certificates > 0 )) || fail 'client keystore: no certificate validity evidence'
    # Recover all private keys as JSSE will, rejecting separate/wrong key passwords.
    # keytool requires a >=6-character destination password even when an existing
    # source PKCS12 legitimately uses a shorter one. Use an unrelated random
    # password for this throwaway recovery probe, never exposed in argv/env.
    od -An -N32 -tx1 -w32 /dev/urandom > "$client_dir/probe.password"
    "${keytool[@]}" -importkeystore -noprompt -srckeystore "$store" -srcstoretype PKCS12 \
        -srcstorepass:file "$password_file" -destkeystore "$client_dir/probe.p12" \
        -deststoretype PKCS12 -deststorepass:file "$client_dir/probe.password" > "$client_dir/import" 2>&1 < /dev/null || fail 'client keystore: private key cannot be recovered'
    imported=false
    while IFS= read -r line; do
        [[ $line != 'Import command completed:'*', 0 entries failed or cancelled' ]] || imported=true
    done < "$client_dir/import"
    [[ $imported == true ]] || fail 'client keystore: private key import failed'
    rm -f "$client_dir/list" "$client_dir/import" "$client_dir/probe.p12" "$client_dir/probe.password"
    # Java @argument-file syntax: quote and escape each value, including spaces,
    # backslashes and quotes. The argv contains only this owner-readable file path.
    argument() {
        local value=$1
        value=${value//\\/\\\\}
        value=${value//\"/\\\"}
        value=${value//$'\t'/\\t}
        value=${value//$'\f'/\\f}
        printf '\"%s\"\n' "$value"
    }
    [[ $store != *[[:cntrl:]]* ]] || fail 'client keystore path must not contain control characters'
    {
        argument "-Djavax.net.ssl.keyStore=$store"
        argument '-Djavax.net.ssl.keyStoreType=PKCS12'
        argument "-Djavax.net.ssl.keyStorePassword=$password"
    } > "$client_dir/java.args"
    chmod 0400 "$client_dir/java.args"
    unset password
    client_options=("@$client_dir/java.args")
    umask 0027
    # The protected argument file remains in the private tmpfs until container exit.
fi
# Match upstream foreground launcher properties without shipping daemon launchers.
# Java is PID 1, inherits the non-root identity, and receives SIGTERM directly.
exec /opt/java/bin/java -server "-Xmx$heap" \
    -XX:+ExitOnOutOfMemoryError -XX:-OmitStackTraceInFastThrow \
    -XX:+ExplicitGCInvokesConcurrent -XX:ReservedCodeCacheSize=256M \
    -XX:ActiveProcessorCount=2 -XX:+EnableDynamicAgentLoading \
    -XX:+UseCompactObjectHeaders -XX:-RewriteBytecodes \
    -Djdk.attach.allowAttachSelf=true -Djdk.nio.maxCachedBufferSize=2000000 \
    -Djava.io.tmpdir=/tmp/trino -Duser.home=/var/lib/trino \
    --enable-native-access=ALL-UNNAMED --add-modules=jdk.incubator.vector \
    --sun-misc-unsafe-memory-access=allow \
    "${ingress_options[@]}" "${trust_options[@]}" "${client_options[@]}" "${tls_options[@]}" "${node_options[@]}" -Dconfig=/etc/trino/config.properties \
    -Dlog.levels-file=/etc/trino/log.properties -Dlog.enable-console=true \
    -cp '/opt/trino/lib/*' io.trino.server.TrinoServer
