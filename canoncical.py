# Canonicalization

# Libraries

import json
import unicodedata
from datetime import datetime

# Timestamp format dictatory

TS_FORMAT = {
    "ssh":          ("%Y %b %d %H:%M:%S", True),
    "linux":        ("%Y %b %d %H:%M:%S", True),
    "macos":        ("%Y %b %d %H:%M:%S", True),

}

# Timestamp normalizing 

def normalize_timestamp(raw, source, year=None):
    patter, needs_year = TS_FORMAT[source]
    raw = " ".join(raw.split())

    if source == "apache_access":
        raw = raw.split(" ")[0]

    if needs_year:
        if year is None:
            raise ValueError(f"'{source}' timestamp have no year; pass year = ")
        raw = f"{year} {raw}"

    return datetime.strptime(raw, pattern).isoformat()



def canonicalize(seq, ts, ts_raw, year_assumed, event_type, description, source):
    record = {
                "seq": seq, "ts": ts, "ts_raw": ts_raw,
                "year_assumed": year_assumed, "event_type": event_type,
                "description": description, "source": source
            }

    for k, v in record.items():
        if isinstance(v, str):
            record[k] = unicodedata.normalize("NFC", v)
    
    return json.dump(record, sort_keys=True, separators=(",", ":"),
                        ensure_ascii=False.encode("utf-8"))