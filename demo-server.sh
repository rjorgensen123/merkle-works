#!/usr/bin/env bash
# Set up and start the test-httpserver demo: the configuration file, a certificate from the
# demo CA, and then the HTTPS server.
set -eu

unset CDPATH
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

usage() {
    cat <<'EOF'
usage: ./demo-server.sh [hostname]

Sets up and starts the test-httpserver demo HTTPS server:
  - when test-httpserver/server.conf does not exist, copies it from
    test-httpserver/server.conf.example, sets its hostname line to the given host
    name, if any, and issues a new certificate;
  - when a host name is given that differs from the one in server.conf, changes the
    hostname line and issues a new certificate;
  - issues a new certificate when test-httpserver/demo-pki.bin does not exist, or when
    the certificate in it is for another host name or is not issued by the CA whose
    trust anchors are in test-pki/;
  - starts the server.
Every certificate is issued by the same demo CA, kept in test-httpserver/ca/; the
first issue creates the CA. The script never deletes the CA.
If issuing fails or is interrupted, server.conf is put back as it was before the run.
The script builds with the default Rust toolchain when it is new enough for the code, and
otherwise with the needed version when rustup has it installed.

  -h, --help   print this help and exit
EOF
}

if [ "$#" -gt 1 ]; then
    echo "error: more than one argument" >&2
    usage >&2
    exit 2
fi
case "${1-}" in
    -h | --help)
        usage
        exit 0
        ;;
    -*)
        echo "error: unknown option: $1" >&2
        usage >&2
        exit 2
        ;;
esac

# A host name from the command line: only letters, digits, hyphens and dots, not empty, and
# not starting or ending with a dot or a hyphen. Checked before anything is written.
given_hostname=""
if [ "$#" -eq 1 ]; then
    case "$1" in
        '' | .* | *. | -* | *- | *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-]*)
            echo "error: '$1' is not a valid host name: use only letters, digits, hyphens and dots, not starting or ending with a dot or a hyphen" >&2
            exit 2
            ;;
    esac
    given_hostname=$1
fi

config_file=test-httpserver/server.conf
example_file=test-httpserver/server.conf.example
pki_file=test-httpserver/demo-pki.bin

# Whether version $1 is version $2 or newer.
version_at_least() {
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$2" ]
}

# The cargo to build with. test-httpserver/Cargo.toml names the Rust version the code needs
# (rust-version). The default cargo is used when it is that version or newer. When it is
# older and rustup has the needed version installed, that one is used. Otherwise the script
# stops here, before anything is written, and says what is missing.
required_rust=$(sed -n 's/^rust-version[[:space:]]*=[[:space:]]*"\([0-9.]*\)".*/\1/p' \
    test-httpserver/Cargo.toml | head -n 1)
default_rust=""
if command -v cargo >/dev/null 2>&1; then
    default_rust=$(cargo --version 2>/dev/null | sed -n 's/^cargo \([0-9.]*\).*/\1/p')
fi
cargo_command=(cargo)
cargo_text=cargo
if [ -n "$required_rust" ]; then
    if [ -n "$default_rust" ] && version_at_least "$default_rust" "$required_rust"; then
        :
    elif command -v rustup >/dev/null 2>&1 &&
        rustup run "$required_rust" cargo --version >/dev/null 2>&1; then
        cargo_command=(rustup run "$required_rust" cargo)
        cargo_text="cargo +$required_rust"
        echo "building with Rust $required_rust: the default is ${default_rust:-not set}, and $required_rust or newer is needed"
    elif [ -z "$default_rust" ]; then
        echo "error: cargo was not found: Rust $required_rust or newer is needed to build the server" >&2
        exit 1
    else
        echo "error: Rust $required_rust or newer is needed to build the server, and the installed one is $default_rust; with rustup, install it with: rustup toolchain install $required_rust" >&2
        exit 1
    fi
fi

run_command() {
    "${cargo_command[@]}" run --release --locked --manifest-path test-httpserver/Cargo.toml -- "$@"
}

# The value of the first `<key> = ...` line in the configuration file, or nothing.
config_value() {
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*//p" "$config_file" |
        sed 's/[[:space:]]*$//' | head -n 1
}

# The content of the configuration file, read byte for byte; the trailing x keeps the final
# newlines through the command substitution and is taken off by the caller.
config_content_x() {
    cat -- "$config_file" && printf x
}

# Replace the value of the first hostname line in the configuration file with $1. Every other
# byte of the file stays as it is, the line endings and the end of the file included. $1 has
# passed the host name check above.
set_hostname() {
    local content rest line cr newline updated="" replaced=no
    local hostname_line='^([[:blank:]]*hostname[[:blank:]]*=[[:blank:]]*)(.*[^[:blank:]])?([[:blank:]]*)$'
    content=$(config_content_x)
    rest=${content%x}
    while [ -n "$rest" ]; do
        if [[ $rest == *$'\n'* ]]; then
            line=${rest%%$'\n'*}
            rest=${rest#*$'\n'}
            newline=$'\n'
        else
            line=$rest
            rest=""
            newline=""
        fi
        cr=""
        if [[ $line == *$'\r' ]]; then
            cr=$'\r'
            line=${line%$'\r'}
        fi
        if [ "$replaced" = no ] && [[ $line =~ $hostname_line ]]; then
            line=${BASH_REMATCH[1]}$1${BASH_REMATCH[3]}
            replaced=yes
        fi
        updated+=$line$cr$newline
    done
    printf '%s' "$updated" >"$config_file"
}

# How the configuration file was before this run: "unchanged", "absent", or "changed" with its
# earlier content in previous_config.
config_before=unchanged
previous_config=""

# Put the configuration file back as it was before this run: removed when it did not exist,
# its earlier content when it was changed.
restore_config() {
    case "$config_before" in
        absent)
            rm -f -- "$config_file"
            echo "demo-server.sh: issuing failed; $config_file is removed, as it did not exist before this run" >&2
            ;;
        changed)
            printf '%s' "$previous_config" >"$config_file"
            echo "demo-server.sh: issuing failed; $config_file is put back as it was before this run" >&2
            ;;
    esac
}

# From the moment the configuration file is written until issuing has succeeded, any exit,
# an interrupt or termination included, puts the file back.
guard_config() {
    trap restore_config EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}

issue=no
if [ ! -e "$config_file" ]; then
    config_before=absent
    guard_config
    cp -- "$example_file" "$config_file"
    if [ -n "$given_hostname" ]; then
        set_hostname "$given_hostname"
    fi
    # A demo-pki.bin that exists already was not issued for this new configuration.
    issue=yes
elif [ -n "$given_hostname" ] && [ "$given_hostname" != "$(config_value hostname)" ]; then
    previous_config=$(config_content_x)
    previous_config=${previous_config%x}
    config_before=changed
    guard_config
    set_hostname "$given_hostname"
    issue=yes
fi
if [ ! -e "$pki_file" ]; then
    issue=yes
fi
# An existing demo-pki.bin is checked as the server checks it at start. Exit code 3: it is for
# another host name, or not issued by the CA whose trust anchors are in test-pki/, and a new
# certificate from the demo CA fixes that. Any other failure stops here.
if [ "$issue" = no ]; then
    check_status=0
    run_command check || check_status=$?
    case $check_status in
        0) ;;
        3)
            echo "issuing a new certificate from the demo CA in test-httpserver/ca/"
            issue=yes
            ;;
        *) exit 1 ;;
    esac
fi
if [ "$issue" = yes ] && ! run_command issue; then
    exit 1
fi
trap - EXIT INT TERM

# Print the settings the file has; a key that cannot be read is left out, and the server
# reports it.
hostname=$(config_value hostname)
address=$(config_value address)
port=$(config_value port)
validity_hours=$(config_value validity_hours)
echo "configuration: $config_file"
if [ -n "$hostname" ]; then
    echo "  hostname = $hostname"
fi
if [ -n "$address" ]; then
    echo "  address = $address"
fi
if [ -n "$port" ]; then
    echo "  port = $port"
fi
if [ -n "$validity_hours" ]; then
    echo "  validity_hours = $validity_hours (for a newly issued certificate)"
fi
if [ -n "$hostname" ]; then
    echo "the server checks at start that the certificate in $pki_file is for $hostname"
fi
if [ -n "$address" ]; then
    case "$address" in
        *:*)
            echo "the example line for the Linux client is given for IPv4 addresses only"
            ;;
        *)
            if [ -n "$hostname" ] && [ -n "$port" ]; then
                client_host=$address
                if [ "$address" = 0.0.0.0 ]; then
                    client_host=127.0.0.1
                fi
                echo "a client on this machine:"
                echo "  $cargo_text run --release --manifest-path linux-client/Cargo.toml -- $client_host:$port --sni $hostname"
            fi
            ;;
    esac
fi
exec "${cargo_command[@]}" run --release --locked --manifest-path test-httpserver/Cargo.toml -- server
