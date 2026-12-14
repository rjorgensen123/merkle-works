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
  - issues a new certificate when test-httpserver/demo-pki.bin does not exist;
  - starts the server.
Every certificate is issued by the same demo CA, kept in test-httpserver/ca/; the
first issue creates the CA. The script never deletes the CA.
If issuing fails or is interrupted, server.conf is put back as it was before the run.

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

run_command() {
    cargo run --release --locked --manifest-path test-httpserver/Cargo.toml -- "$@"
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
                echo "  cargo run --release --manifest-path linux-client/Cargo.toml -- demo $client_host:$port --sni $hostname"
            fi
            ;;
    esac
fi
exec cargo run --release --locked --manifest-path test-httpserver/Cargo.toml -- server
