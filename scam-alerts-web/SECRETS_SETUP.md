# Externalized Secrets & Configuration Guide
$env:DB_SEC_DEV_PASSWORD = "<your-sec-dev-password>"
$env:APP_AES_SECRET_KEY = "<your-32-byte-or-base64-aes-key>"
# Optional for real SMTP verification emails:
# $env:MAIL_HOST = "smtp.gmail.com"
# $env:MAIL_PORT = "587"
# $env:MAIL_USERNAME = "<your-smtp-username>"
# $env:MAIL_PASSWORD = "<your-smtp-app-password>"
.\mvnw.cmd spring-boot:run
All database passwords, SMTP credentials, AES-GCM encryption keys, and optional API keys are externalized from Java source code and `src/main/resources/application.properties`.

## How Secrets Are Loaded

`src/main/resources/application.properties` imports optional untracked files:
```properties
spring.config.import=optional:file:./config/application-secrets.properties,optional:file:./scam-alerts-web/config/application-secrets.properties,optional:file:./application-secrets.properties,optional:file:./scam-alerts-web/application-secrets.properties
```

You can supply secrets using **either** method:

### Option 1: Untracked External Properties File
1. Copy `config/application-secrets.example.properties` to `config/application-secrets.properties` (already excluded in `.gitignore`).
2. Fill in real values for `DB_SEC_DEV_PASSWORD`, `APP_AES_SECRET_KEY`, and (optionally) `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_FROM`, `APP_EXTERNAL_API_KEY`.

### Option 2: Operating System Environment Variables
In PowerShell (from `scam-alerts-web`):
```powershell
$env:DB_SEC_DEV_PASSWORD = "<your-sec-dev-password>"
$env:APP_AES_SECRET_KEY = "<your-32-byte-or-strong-aes-key>"
# Optional SMTP credentials (if omitted, fallback JavaMailSender keeps startup working safely):
# $env:MAIL_HOST = "smtp.gmail.com"
# $env:MAIL_PORT = "587"
# $env:MAIL_USERNAME = "<your-smtp-user>"
# $env:MAIL_PASSWORD = "<your-smtp-app-password>"
.\mvnw.cmd spring-boot:run
```
