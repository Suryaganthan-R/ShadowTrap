from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from dashboard.auth import is_authenticated
from dashboard.live_ws import manager

router = APIRouter()


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    if not is_authenticated(websocket):
        await websocket.close(code=1008)
        return

    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
