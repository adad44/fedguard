# FedGuard Monitoring Dashboard

Enterprise-grade monitoring dashboard for FedGuard compliance scanning. Visualize security findings, track compliance trends, and generate audit-ready reports.

## Features

- **Real-time Scan Visualization**: View findings by severity, category, and file
- **Trend Analysis**: Track compliance posture over time
- **Multi-project Support**: Monitor multiple repositories from single dashboard
- **Audit Reports**: Generate PDF/HTML compliance reports for stakeholders
- **Role-based Access**: Admin and viewer roles for team collaboration
- **Webhook Notifications**: Slack/Teams alerts for critical findings

## Quick Start

### Docker (Recommended)
```bash
docker build -t fedguard-dashboard -f dashboard/Dockerfile .
docker run -p 8080:8080 -v $(pwd)/reports:/data fedguard-dashboard
```

### Local Development
```bash
cd dashboard
go run cmd/server/main.go
```

Open http://localhost:8080

## Architecture

```
dashboard/
├── cmd/server/         # Go HTTP server
├── web/               # Static assets (HTML/CSS/JS)
├── internal/
│   ├── api/          # REST API handlers
│   ├── store/        # Report storage/retrieval
│   └── notifier/     # Webhook notifications
└── Dockerfile
```

## API Endpoints

- `GET /api/reports` - List all scan reports
- `GET /api/reports/:id` - Get specific report details
- `GET /api/summary` - Compliance summary statistics
- `GET /api/trends` - Historical trend data
- `POST /api/webhooks` - Configure notification webhooks

## Screenshots

*Dashboard Overview* - Real-time compliance status across all projects
*Findings Detail* - Drill down into specific security issues  
*Trend Analysis* - Track improvements over time

## Enterprise Features

- **SSO Integration**: SAML/OAuth2 support
- **Audit Logging**: Complete activity trail
- **Custom Policies**: Define organization-specific rules
- **Scheduled Scanning**: Automated compliance checks
- **Export Formats**: PDF, HTML, CSV reports

## Configuration

Environment variables:
```bash
FEDGUARD_DASHBOARD_PORT=8080
FEDGUARD_REPORTS_DIR=/data/reports
FEDGUARD_WEBHOOK_URL=https://hooks.slack.com/...
FEDGUARD_AUTH_MODE=none # or 'basic', 'oauth'
```

## For Potential Clients

This dashboard transforms FedGuard from a CLI tool into a complete compliance platform:

1. **CISO/Security Teams**: High-level compliance dashboards and trend reports
2. **DevOps/Platform**: Integration with CI/CD pipelines and automated scanning
3. **Auditors**: Exportable evidence packages and compliance trails
4. **Developers**: Clear remediation guidance per finding

## License

Same as FedGuard (see root LICENSE)