---
'@sokpheak/sp-jwt-auth': minor
---

`sessions(auth, { host: 'sp-jwt-auth' })` and `spJwtAuthSessionEndpoints` work with the session routes `sopheak/sp-jwt-auth` 1.1.0 ships (`session_routes.enabled`): `revokeOthers()` sends `DELETE` with no body, and `list()` adds camelCase names (`deviceId`, `deviceName`, `ip`, `userAgent`, `lastActiveAt`, `createdAt`) next to the package's snake_case fields. Without the option nothing changes.
