# Project 6: Zero-Trust Policy Engine

## **Overview**
A centralized security wrapper enforcing strict identity and access management (IAM) policies beyond simple role-based checks.

## **Architectural Patterns**

### **1. Claim-Based Policy Authorization**
We implement complex policies using `IAuthorizationRequirement`.
- **Example**: "A user can only access a resource if they are the Owner AND accessing from a Trusted IP range."
- This moves security logic out of the controller and into a centralized, reusable engine.

### **2. Rate Limiting**
Prevents DDoS and brute-force attacks by limiting requests per user/IP using the built-in .NET 7+ **Rate Limiting middleware**.

### **3. Security Headers**
Uses `NetEscapades.AspNetCore.SecurityHeaders` to automatically inject:
- **Content Security Policy (CSP)**
- **X-Frame-Options**
- **Strict-Transport-Security (HSTS)**
These harden the API against common OWASP Top 10 vulnerabilities like XSS and Clickjacking.

---
## **Key Policy**
- `AdvancedSecurePolicy`: Authenticated + ResourceOwner + TrustedIP.
