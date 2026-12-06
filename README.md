# Scam Reporting Web Application

A secure web application built for reporting scams and suspicious contact/payment details, developed as part of a **Secure Software Development** course. The platform combines a **Spring Boot** backend with a lightweight, dark-themed **HTML/CSS/JavaScript** frontend and relational database persistence, emphasizing defense-in-depth authentication, input validation, and sensitive data protection.

---

## Key Features

* **Scam Report Submission & Tracking:** Allows authenticated users to submit scam reports (such as scam type, report status, and sensitive contact or IBAN details) linked to their account ownership (`reporter_id`).
* **Integrated Authentication & Email Verification:** Combines login, registration, and email verification into a streamlined user flow without requiring separate UI tabs.
* **Sensitive Data Protection:** Hashes user passwords using **BCrypt** and encrypts sensitive contact/IBAN fields prior to database persistence (`contact_encrypted`).
* **Session-Based Access Control:** Uses HTTP session cookies (`credentials: 'include'`) and role/ownership checks to protect authenticated endpoints and user resources.
* **Responsive Dark UI:** Clean, dark-mode web interface designed for readability across desktop and mobile browsers during local LAN testing.

---

## Security Architecture & Controls

1. **Password Hashing (BCrypt):** Passwords are never stored in plaintext; salted BCrypt hashes are stored in the users table (`password_hash`) and verified during authentication.
2. **Encryption at Rest (`contact_encrypted`):** Sensitive contact information or IBAN values are encrypted before being stored in the database so raw values are not exposed directly in table records.
3. **Session Management & Cookies:** Authenticated requests rely on server-managed sessions and cookie credentials (`credentials: 'include'`) configured properly for local development and LAN IP testing.
4. **Input Validation & Error Handling:** Backend controllers and services validate incoming payloads and enforce proper authorization and status codes.
5. **Secrets & Environment Hygiene:** Local credentials, API/encryption keys, and build artifacts are excluded from version control via `.gitignore`.

---

## Tech Stack

* **Backend:** Java, Spring Boot (Spring Web, Security configuration, Validation, Service/Repository layers)
* **Frontend:** HTML5, CSS3 (Dark Theme), Vanilla JavaScript (`fetch` with `credentials: 'include'`)
* **Database:** Relational SQL Database (MySQL / SQLite)
* **Testing & Tooling:** JUnit / Spring Boot Test, Git & GitHub

---

## Project Structure

```text
scam-alerts-web/
├── src/
│   ├── main/
│   │   ├── java/com/scamalerts/scam_alerts_web/
│   │   │   ├── config/          # Security & CORS/Session configuration
│   │   │   ├── controller/      # REST / MVC endpoints & request validation
│   │   │   ├── service/         # Business logic, auth & verification flow
│   │   │   ├── repository/      # Data access layer
│   │   │   └── security/        # Encryption & security utilities
│   │   └── resources/
│   │       ├── static/          # index.html, styles.css, client JS
│   │       └── application.properties
│   └── test/
│       └── java/com/scamalerts/scam_alerts_web/
│           └── security/        # Security & encryption unit/integration tests
├── pom.xml
└── README.md
