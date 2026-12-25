# firewall-manager
Universal iptables script to simplify firewall setup

## Extras
The `extras` array in the config holds custom rules beyond the built-in `ssh`, `http` and `https` entries. Each item is either a raw string or an object.

### Raw strings
A string is treated as a ready-made command and appended to the command list as-is, unless an identical command is already in the list.

Write the rule the way `iptables -S` prints it, otherwise the duplicate check won't recognise it. iptables normalises rules when saving them, so for example `--dport` always comes with an explicit `-m tcp` (or `-m udp`):
```json
"extras": [
    "iptables -A INPUT -p tcp -m tcp --dport 25565 -j ACCEPT",
    "iptables -A INPUT -p icmp -j ACCEPT"
]
```

### Objects
An object describes a single port rule. Keys are matched case-insensitively.
```json
"extras": [
    {
        "enabled": true,
        "protocol": "tcp",
        "port": 25565,
        "policy": "allow_by_ipset",
        "ipset_v4": {
            "name": "mc_allowed_v4",
            "list": ["203.0.113.10", "198.51.100.0/24"]
        },
        "ipset_v6": {
            "name": "mc_allowed_v6",
            "list": ["2001:db8::/32"]
        },
        "domains": null
    }
]
```

| Field | Type | Description |
|---|---|---|
| `enabled` | bool | Whether the rule is active |
| `protocol` | string | Protocol for the rule (e.g. `tcp`, `udp`) |
| `port` | int | Single port. Set either this or `ports`, not both |
| `ports` | int array | Up to 15 ports. Set either this or `port`, not both |
| `policy` | string | How traffic to the port is handled |
| `ipset_v4` | object | `name` and `list` of IPv4 addresses/ranges, used by `allow_by_ipset` and `deny_by_ipset` |
| `ipset_v6` | object | `name` and `list` of IPv6 addresses/ranges, used by `allow_by_ipset` and `deny_by_ipset` |
| `domains` | array or null | Domains to resolve and keep in an ipset, see [Domains](#domains) |

Note that the object form of `ipset_v4`/`ipset_v6` (with `name` and `list`) differs from the empty-array placeholders in the built-in `ssh`/`http`/`https` entries.

### Policy types

| Policy | Action | Matches |
|---|---|---|
| `allow_all` | ACCEPT | Any source |
| `deny_all` | DROP | Any source |
| `allow_by_ipset` | ACCEPT | Sources in the rule's ipsets |
| `deny_by_ipset` | DROP | Sources in the rule's ipsets |
| `cloudflare_only` | ACCEPT | Cloudflare's IP ranges |
| `bunny_only` | ACCEPT | Bunny's IP ranges |
| `fastly_only` | ACCEPT | Fastly's IP ranges |
| `filter_by_ipset` | ACCEPT | Same as `allow_by_ipset`, kept for older configs. Use `allow_by_ipset` in new ones |

Any other value is rejected with an `invalid actionPolicy` error.

### How objects are processed

**`policy: "allow_by_ipset"`**
**`policy: "deny_by_ipset"`**

1. An IPv4 ipset is created with `ipset_v4.name`, and each entry in `ipset_v4.list` is added to it.
2. An IPv6 ipset is created with `ipset_v6.name`, and each entry in `ipset_v6.list` is added to it.
3. The ipset create/add commands are queued into the ipset command list.
4. One iptables rule is generated for IPv4 and one for IPv6, both referencing the matching ipset by name, and appended unless they already exist.

## Domains
The `domains` field on `ssh`, `http`, `https`, and any `extras` entry keeps dynamic DNS/changing IPs allowed without a restart. Each entry gets its own background refresh task, syncs its named IPv4/IPv6 ipsets to match the latest resolution (clearing stale entries if a family resolves empty), and generates a matching `match-set` rule using the parent rule's settings. Domain ipsets are separate from static `ipset_v4`/`ipset_v6` lists.

Set it to `null` if unused:
```json
"domains": null
```

Example:
```json
"domains": [
    {
        "domain": "example.com",
        "ipset_v4": "domain_v4",
        "ipset_v6": "domain_v6"
    }
]
```

| Field | Type | Description |
|---|---|---|
| `domain` | string | Domain to resolve |
| `ipset_v4` | string | Unique IPv4 ipset name for this domain entry |
| `ipset_v6` | string | Unique IPv6 ipset name for this domain entry |

Each domain entry must use unique `ipset_v4` and `ipset_v6` names; sharing a set name across entries will overwrite/clear entries from other rules.

## Preservation
Docker and Kubernetes firewall rules are preserved, make sure your NAT bridges don't expose anything to the public internet that shouldn't be.

Check what's exposed before you rely on this:

```sh
# containers publishing ports on all interfaces
docker ps --format '{{.Names}}\t{{.Ports}}' | grep '0.0.0.0'

# what's actually listening on the host
ss -tlnp | grep -E '0\.0\.0\.0|\[::\]'

# the NAT rules Docker created
iptables -t nat -L DOCKER -n -v
```

To keep a port private, bind it to localhost (`-p 127.0.0.1:8080:80`) instead of publishing it on all interfaces.

## Fallbacks
If fetching IP lists from Bunny, Cloudflare or Fastly fails, it falls back to JSONs hosted on [https://cdn.perosofic.dev](https://cdn.perosofic.dev) (backed by Cloudflare S3). Failures are rare, though the fallback data can be stale.

## Requirements
- iptables
- ipset
- grep
