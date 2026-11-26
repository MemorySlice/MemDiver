# MemDiver Web frontend

The React workspace uses the MemDiver FastAPI server to open captures, run
analysis, and save sessions. Run the Node commands from the repository root.
The frontend and end-to-end tests share the root lockfile.

## Run the development workspace

Start the backend in one terminal.

```bash
memdiver web --port 8080
```

Start Vite in another terminal.

```bash
npm ci
npm run dev
```

Open the URL printed by Vite. Set `VITE_BACKEND_PORT` when the API uses a
port other than 8080.

## Check and build

```bash
npm run typecheck
npm run lint
npm run test:run
npm run build
```

The build writes `frontend/dist/`. The API serves this bundle at `/`.
See the [contributor guide](../docs/contributing/index.md) for end-to-end
tests and screenshot checks.
