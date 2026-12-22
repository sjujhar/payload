"""PayLab: a deliberately vulnerable card API for security practice. Run on localhost only."""
from typing import Literal

from fastapi import Body, Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

import bcrypt

from app import auth
from app.db import connect


class CardControls(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dailyLimit: int = Field(ge=0, le=10_000)
    status: Literal["ACTIVE", "BLOCKED"]


def create_app() -> FastAPI:
    app = FastAPI(title="PayLab")
    db = connect()

    def current_user(authorization: str = Header(default="")) -> dict:
        try:
            scheme, token = authorization.split(" ", 1)
            if scheme != "Bearer":
                raise ValueError("not a bearer token")
            claims = auth.verify(token)
            return {"id": int(claims["sub"]), "role": claims["role"]}
        except Exception:
            raise HTTPException(401, "invalid token")

    def require_admin(user: dict = Depends(current_user)) -> dict:
        if user["role"] != "ADMIN":
            raise HTTPException(403, "admin role required")
        return user

    def find_card(sql: str, args: tuple) -> dict:
        row = db.execute(sql, args).fetchone()
        if row is None:
            raise HTTPException(404, "card not found")
        # VULNERABLE: the response carries the full card number and CVV.
        return {"id": row["id"], "pan": row["pan"], "cvv": row["cvv"], "dailyLimit": row["daily_limit"],
                "status": row["status"], "nickname": row["nickname"]}

    @app.post("/api/login")
    def login(body: dict = Body(...)):
        row = db.execute("SELECT * FROM users WHERE username = ?", (str(body.get("username")),)).fetchone()
        password = str(body.get("password", "")).encode()[:72]
        if row is None or not bcrypt.checkpw(password, row["password_hash"]):
            raise HTTPException(401, "invalid credentials")
        return {"token": auth.issue(row["id"], row["role"])}

    @app.get("/api/cards/{card_id}")
    def get_card(card_id: int, user: dict = Depends(current_user)):
        # Ownership is part of the query. Someone else's card looks the same as a missing one.
        return find_card("SELECT * FROM cards WHERE id = ? AND owner_id = ?", (card_id, user["id"]))

    @app.patch("/api/cards/{card_id}")
    def update_card(card_id: int, changes: dict = Body(...), user: dict = Depends(current_user)):
        find_card("SELECT * FROM cards WHERE id = ? AND owner_id = ?", (card_id, user["id"]))
        # VULNERABLE: client-supplied fields go straight to the card (mass assignment).
        columns = {"nickname": "nickname", "dailyLimit": "daily_limit", "status": "status"}
        for field, value in changes.items():
            if field in columns:
                db.execute(f"UPDATE cards SET {columns[field]} = ? WHERE id = ?", (value, card_id))
        db.commit()
        return find_card("SELECT * FROM cards WHERE id = ?", (card_id,))

    @app.put("/api/admin/cards/{card_id}/controls")
    def admin_controls(card_id: int, body: CardControls, user: dict = Depends(require_admin)):
        db.execute("UPDATE cards SET daily_limit = ?, status = ? WHERE id = ?",
                   (body.dailyLimit, body.status, card_id))
        db.commit()
        return find_card("SELECT * FROM cards WHERE id = ?", (card_id,))

    @app.get("/api/transactions")
    def transactions(q: str = "", user: dict = Depends(current_user)):
        # VULNERABLE: the search term is concatenated into the SQL statement.
        sql = f"SELECT merchant, amount_cents FROM transactions WHERE owner_id = {user['id']} AND merchant LIKE '%{q}%'"
        return [dict(row) for row in db.execute(sql).fetchall()]

    return app


app = create_app()
