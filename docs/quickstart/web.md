# Web UI quickstart

Start the Web UI with the console command. Open `http://127.0.0.1:8080`
for the default local server.

```bash
memdiver          # equivalent to: memdiver web
memdiver web --port 8080
```

The port is `--port` if given, otherwise `MEMDIVER_PORT` (environment or
`.env`), otherwise `8080`. See
[Configuration](../user_guide/configuration.md).

Select **New session**. In the wizard, choose a process dump, a memory image,
or a folder of captures. For full-memory images and Linux ISF reconstruction,
install with `pip install "memdiver[image]"` in the server environment and restart MemDiver.
Follow the prompts for the selected input. For
examples, see the [Web UI tour](../user_guide/web_ui_tour.md).

## What you see

- **Main panel** — hex viewer with color-coded byte classification (key / structural / dynamic).
- **Sidebar** — tabs for bookmarks, dumps, format, structures, sessions, and import.
- **Bottom tabs** — analysis, results, strings, entropy, consensus, live-consensus, architect, experiment, convergence, verify-key, pipeline.
- **Detail panel** — neighborhood overlay, structure overlay, or result summary.

## Dataset layout expected by the wizard

See [](../file_formats/dataset_layout.md).

## API docs

Swagger UI at `/docs`, ReDoc at `/redoc`, OpenAPI JSON at `/openapi.json`. WebSocket task progress at `/ws/tasks/{task_id}`.
