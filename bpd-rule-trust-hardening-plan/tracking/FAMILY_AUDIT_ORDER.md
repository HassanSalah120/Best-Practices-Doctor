# Recommended Family Audit Order

1. React dangerous HTML / DOM XSS
2. Rate limiting wrapper family verification
3. Debug exposure wrapper family verification
4. Redirect wrapper family verification
5. SQL/raw SQL
6. Authorization / ownership
7. React list keys
8. Error boundaries
9. Tenancy
10. Security headers / CSP
11. Controller architecture
12. Inertia/API route contract
13. React hook/memoization advice
14. Async React handlers
15. Queue/async reliability
16. File upload/archive handling
17. Accessibility focus
18. Tailwind/CSS style overlap
19. API resource/response shape
20. Advisory/suggestion rules

The first families exercise existing canonicalization mechanisms; SQL/auth/tenancy carry high consequence and false-positive cost; style/advisory families come later because they are lower risk.
