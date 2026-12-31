"""Thin wrapper around the vendored Necurs generator (DGA 3, time-based)."""
import datetime as dt
from .necurs_original import generate_necurs_domain as _gen

MAGIC = 9          # magic number of the analysed sample (Bader)
N_DOMAINS = 2048   # sequence numbers 0..2047
THREADS = 16       # 16 threads x 128 names (Bader)

def generate_necurs_domain(seq, magic, date):
    return _gen(seq, magic, date)

def domains_for(date):
    """date: datetime or date. Output changes every 4 days (day >> 2)."""
    if not isinstance(date, dt.datetime):
        date = dt.datetime(date.year, date.month, date.day)
    return [_gen(i, MAGIC, date) for i in range(N_DOMAINS)]
