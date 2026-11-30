from pathlib import Path

from support import write_tree

from bearscan.analysis.codemap import build_code_map
from bearscan.analysis.jsroutes import javascript_routes
from bearscan.analysis.model import Route
from bearscan.analysis.units import is_guarded
from bearscan.checks.files import collect_files

FASTAPI_APP = {
    "app/__init__.py": "",
    "app/main.py": (
        "from fastapi import FastAPI\n"
        "from app.api import router as api_router\n"
        "app = FastAPI()\n"
        'app.include_router(api_router, prefix="/api")\n'
    ),
    "app/api/__init__.py": (
        "from fastapi import APIRouter, Depends\n"
        "from app.api import admin, items\n"
        "from app.deps import get_admin\n"
        "_admin_only = [Depends(get_admin)]\n"
        "router = APIRouter()\n"
        "router.include_router(items.router)\n"
        "router.include_router(admin.router, dependencies=_admin_only)\n"
    ),
    "app/api/items.py": (
        "from fastapi import APIRouter, Depends\n"
        "from app.deps import get_current_user, get_db\n"
        "from app.services import store\n"
        'router = APIRouter(prefix="/items")\n'
        "\n"
        '@router.get("/{item_id}")\n'
        "async def read_item(item_id: int, user=Depends(get_current_user), db=Depends(get_db)):\n"
        "    return await store.load(db, item_id)\n"
        "\n"
        '@router.post("/public")\n'
        "async def public_create(body: dict):\n"
        "    return body\n"
    ),
    "app/api/admin.py": (
        "from fastapi import APIRouter, Depends\n"
        "from ..deps import require_level\n"
        'router = APIRouter(prefix="/admin")\n'
        "\n"
        '@router.delete("/users/{user_id}", dependencies=[Depends(require_level("owner"))])\n'
        "async def delete_user(user_id: int):\n"
        "    return None\n"
    ),
    "app/deps.py": (
        "def get_current_user():\n    return None\n\n"
        "def get_admin():\n    return None\n\n"
        "def get_db():\n    return None\n\n"
        "def require_level(level):\n    return level\n"
    ),
    "app/services/__init__.py": "",
    "app/services/store.py": (
        "async def load(db, item_id):\n    return _query(db, item_id)\n\n"
        "def _query(db, item_id):\n    return db.get(item_id)\n"
    ),
}


def routes_by_url(root: Path) -> dict[str, Route]:
    code_map = build_code_map(root, collect_files(root).files)
    return {route.label: route for route in code_map.routes}


def test_should_compose_full_urls_and_guards_across_included_routers(tmp_path: Path) -> None:
    routes = routes_by_url(write_tree(tmp_path, FASTAPI_APP))

    item = routes["GET /api/items/{item_id}"]
    assert item.dependencies == ("get_current_user", "get_db")
    assert (item.guards[0].file, item.guards[0].name) == ("app/deps.py", "get_current_user")
    assert not is_guarded(routes["POST /api/items/public"])


def test_should_resolve_guard_lists_and_factories_on_routers(tmp_path: Path) -> None:
    routes = routes_by_url(write_tree(tmp_path, FASTAPI_APP))

    admin = routes["DELETE /api/admin/users/{user_id}"]

    assert set(admin.dependencies) == {"get_admin", "require_level"}
    assert ("app/deps.py", "require_level") in [(g.file, g.name) for g in admin.guards]


def test_should_follow_called_functions_into_other_modules(tmp_path: Path) -> None:
    routes = routes_by_url(write_tree(tmp_path, FASTAPI_APP))

    helpers = [(h.file, h.name) for h in routes["GET /api/items/{item_id}"].helpers]

    assert helpers == [("app/services/store.py", "load"), ("app/services/store.py", "_query")]


def test_should_read_express_routes_only_from_server_files() -> None:
    server = (
        'const express = require("express");\nconst router = express.Router();\n'
        'router.get("/users/:id", requireAuth, async (req, res) => {\n'
        "  res.json(await load(req.params.id));\n});\n"
    )
    client = 'export const load = () => api.get("/admin/users");\n'

    [route] = javascript_routes("server/users.js", server)

    assert (route.label, route.dependencies) == ("GET /users/:id", ("requireAuth",))
    assert (route.handler.start, route.handler.end) == (3, 5)
    assert javascript_routes("web/src/users.ts", client) == []


def test_should_map_next_route_handlers_and_supabase_functions() -> None:
    next_route = "export async function GET(request: Request) {\n  return Response.json({});\n}\n"
    edge = 'Deno.serve(async (req) => {\n  return new Response("ok");\n});\n'

    [route] = javascript_routes("web/app/api/users/[id]/route.ts", next_route)
    [function] = javascript_routes("supabase/functions/invite/index.ts", edge)

    assert route.label == "GET /api/users/[id]"
    assert function.label == "ANY /functions/v1/invite"


def test_should_skip_tests_and_hidden_tool_folders(tmp_path: Path) -> None:
    tree = {
        "tests/test_api.py": 'r = APIRouter()\n@r.get("/x")\ndef x():\n    pass\n',
        ".claude/hooks/auth.py": "def check():\n    return True\n",
        "app/security.py": "def verify():\n    return True\n",
    }
    root = write_tree(tmp_path, tree)

    code_map = build_code_map(root, collect_files(root).files)

    assert code_map.routes == ()
    assert code_map.sensitive_files == ("app/security.py",)
