"""Persistence model for portal host bindings; never stores raw handoff codes."""

from sqlalchemy import BigInteger, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column

from kanade.persistence.db import Base


class HostBinding(Base):
    __tablename__ = "host_bindings"
    __table_args__ = (
        Index("ix_host_bindings_owner_expiry", "owner_id", "expires_at"),
        Index("ix_host_bindings_expiry", "expires_at"),
    )

    code_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_id: Mapped[str] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    public_key: Mapped[str] = mapped_column(String(44), nullable=False)
    label: Mapped[str] = mapped_column(String(64), nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    installation_id: Mapped[str | None] = mapped_column(ForeignKey("installations.id", ondelete="CASCADE"))
