# MCP

GoMailer has an optional, **read-only** [MCP](https://modelcontextprotocol.io) endpoint, so an AI assistant can answer questions such as "why didn't this email arrive?" or "is DNS correct for example.com?".

## Turn it on

1. Generate a token: `openssl rand -hex 32`
2. Set it as `MCP_TOKEN` and redeploy. The endpoint is then at `https://mail.example.com/mcp`.
3. Connect Claude Code:

```bash
claude mcp add --transport http gomailer https://mail.example.com/mcp \
  --header "Authorization: Bearer YOUR_MCP_TOKEN"
```

The admin UI shows the same steps with your URL filled in, under **Setup guide → MCP**:

![Setup guide: MCP tab](images/setup-guide-mcp.png)

Any MCP client that supports Streamable HTTP and a custom `Authorization` header works. Clients that only support OAuth don't.

To revoke access, change `MCP_TOKEN`, or empty it to turn MCP off, and redeploy.

## Tools

| Tool | What it returns |
|---|---|
| `get_status` | Last 24 hours, queue, delivery mode, hostname and reverse DNS check |
| `search_deliveries` | Mail log, filtered by text and status |
| `get_message` | One message: every recipient's status and the delivery timeline |
| `list_rejections` | Submissions GoMailer refused, and why |
| `list_domains` | Configured sending domains |
| `check_domain_dns` | Live DKIM, SPF, DMARC and MX check, plus the recommended records |

## Security

- No tool sends mail or changes anything. The token doesn't work for the send API or the admin UI, and API keys don't work for MCP.
- Message bodies, DKIM private keys, API keys and client IPs are never returned.
- Sender and recipient addresses, subjects and SMTP responses **are** returned, and go to your AI provider. Consider that before enabling it for client mail.
- Subjects and SMTP responses can be written by strangers. The assistant is told to treat them as data, but be careful if the same session has other tools that can act on your behalf.
- Failed logins count towards the auto-ban, and requests are limited to 120 per minute per IP.
