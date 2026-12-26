# BTIS dashboard

Use the [root setup guide](../README.md). This is the active React and TypeScript frontend. Run `npm ci`, then `npm run dev` from this directory. To target a different server, set `VITE_API_URL` to its complete API base URL, including `/api`, before building. Socket.IO connects at the same origin. Allow the dashboard origin on the backend.

Run `npm test` for API contract checks, `npm run lint` for ESLint and `npm run build` for TypeScript and the production bundle. Use Node 24 or 25.
