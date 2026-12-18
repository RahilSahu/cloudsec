# DigitalOcean

Modules covered: network

## Token scopes

File: `digitalocean-token-scopes.txt`

```txt
account:read
droplet:read
firewall:read
database:read
load_balancer:read
```

## Notes

- Do not use a full-access token; choose Custom Scopes and read only.
- Set an expiry and revoke the token when the assessment ends.
