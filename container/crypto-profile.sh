# shellcheck shell=bash
# Sourced by the guarded entrypoint. This is the single TLS policy registry.
# cnsa2 is reserved and deliberately unavailable until end-to-end qualification.
crypto_profile() {
    local variant group suite info line disabled='' collecting=false
    variant=$(cat /usr/share/trino-ubi/java-variant) || fail 'missing Java variant identity'
    case $variant in java25|java27-qualification) ;; *) fail 'unknown Java variant identity' ;; esac
    crypto=${TRINO_CRYPTO_PROFILE-hybrid-pq}
    protocols=TLSv1.3
    suites=TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256
    case $crypto in
        hybrid-pq)
            groups=X25519,secp256r1
            # Java 25 remains a declared classical residual. Qualification must
            # not assume that standalone ML-KEM implies TLS hybrid support.
            if [[ $variant == java27-qualification ]]; then groups=X25519MLKEM768,$groups; fi
            ;;
        classical-compat) groups=X25519,secp256r1 ;;
        *) fail 'unknown or unavailable TRINO_CRYPTO_PROFILE' ;;
    esac
    # No native property may independently widen or silently replace the profile.
    # config is the entrypoint's validated associative array.
    # shellcheck disable=SC2154
    for key in "${!config[@]}"; do
        case $key in
            *cipher*|*protocol*|*namedGroups*|*provider*) fail "TLS algorithm overrides belong to TRINO_CRYPTO_PROFILE: $key" ;;
        esac
    done
    # Plugin/catalog clients have their own Airlift settings. They cannot widen
    # the JVM policy through an independent native algorithm list either.
    local policy_file mode
    local -A component
    for policy_file in /etc/trino/access-control.properties /etc/trino/catalog/*.properties; do
        [[ -e $policy_file || -L $policy_file ]] || continue
        component=()
        mode=strict
        [[ $policy_file != /etc/trino/catalog/* ]] || mode=catalog
        read_properties "$policy_file" component "$mode"
        for key in "${!component[@]}"; do
            case $key in
                *cipher*|*protocol*|*namedGroups*|*provider*)
                    # The guard cannot validate a value Trino resolves later.
                    # Keep this fail-closed even if literal policies evolve.
                    if [[ $mode == catalog && ${component[$key]} == *"\${ENV:"* ]]; then
                        fail "TLS algorithm overrides cannot use unresolved catalog ENV values: $key"
                    fi
                    fail "TLS algorithm overrides belong to TRINO_CRYPTO_PROFILE: $key"
                    ;;
            esac
        done
    done
    # Preserve the shipped JDK's entire disabledAlgorithms policy, including
    # continuations and includes. Add TLS 1.2 to constrain explicit Jetty contexts
    # as well as contexts using jdk.tls.{client,server}.protocols defaults.
    while IFS= read -r line || [[ -n $line ]]; do
        if [[ $line == jdk.tls.disabledAlgorithms=* ]]; then
            [[ -z $disabled ]] || fail 'ambiguous JDK disabledAlgorithms policy'
            line=${line#*=}; collecting=true
        elif [[ $collecting != true ]]; then
            continue
        fi
        if [[ $line == *\\ ]]; then
            disabled+=${line%\\}
        else
            disabled+=$line; collecting=false
            break
        fi
    done < /opt/java/conf/security/java.security
    [[ -n $disabled && $collecting == false ]] || fail 'missing JDK disabledAlgorithms policy'
    umask 0077
    crypto_dir=$(mktemp -d /tmp/trino/crypto.XXXXXXXX)
    printf 'jdk.tls.disabledAlgorithms=%s, TLSv1.2\n' "$disabled" > "$crypto_dir/security.properties"
    chmod 0400 "$crypto_dir/security.properties"
    # Consumed by the entrypoint and reused by the native outbound probe.
    # shellcheck disable=SC2034
    tls_options=("-Djava.security.properties=$crypto_dir/security.properties"
                 "-Djdk.tls.namedGroups=$groups" "-Djdk.tls.client.protocols=$protocols"
                 "-Djdk.tls.server.protocols=$protocols" "-Djdk.tls.client.cipherSuites=$suites"
                 "-Djdk.tls.server.cipherSuites=$suites")
    # JSSE ignores individual unavailable groups in a list. Test each group alone
    # so an unavailable provider/group aborts before Trino opens a listener.
    local -a selected_groups selected_suites
    IFS=, read -r -a selected_groups <<< "$groups"
    for group in "${selected_groups[@]}"; do
        /opt/java/bin/keytool "-J-Djava.security.properties=$crypto_dir/security.properties" \
            "-J-Djdk.tls.namedGroups=$group" "-J-Djdk.tls.client.protocols=$protocols" \
            "-J-Djdk.tls.client.cipherSuites=$suites" -showinfo -tls > /dev/null 2>&1 || fail "JSSE group/provider unavailable: $group"
    done
    IFS=, read -r -a selected_suites <<< "$suites"
    for suite in "${selected_suites[@]}"; do
        info=$(/opt/java/bin/keytool "-J-Djava.security.properties=$crypto_dir/security.properties" \
            "-J-Djdk.tls.namedGroups=$groups" "-J-Djdk.tls.client.protocols=$protocols" \
            "-J-Djdk.tls.client.cipherSuites=$suite" -showinfo -tls 2>/dev/null) || fail "JSSE cipher unavailable: $suite"
        [[ $'\n'$info$'\n' == *$'\n'"$suite"$'\n'* ]] || fail "JSSE cipher unavailable: $suite"
        [[ $'\n'$info$'\n' == *$'\n'"$protocols"$'\n'* ]] || fail 'JSSE protocol unavailable'
    done
    printf 'crypto_profile=%s version=1 java_variant=%s provider=SunJSSE protocols=%s groups=%s suites=%s\n' \
        "$crypto" "$variant" "$protocols" "$groups" "$suites" >&2
    if [[ $crypto == hybrid-pq && $variant == java25 ]]; then
        printf 'crypto_residual=java25-classical TLS hybrid qualification requires the Java 27 variant\n' >&2
    fi
    umask 0027
}
