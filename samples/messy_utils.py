from math import *

# TODO: rewrite this module properly one day


def classify_record(record):
    if record["type"] == "a":
        if record.get("flag"):
            for item in record["items"]:
                if item["score"] > 10:
                    if item["status"] == "active":
                        return "high"
                    elif item["status"] == "pending":
                        return "medium"
                elif item["score"] > 5 and record.get("priority"):
                    return "medium"
        else:
            while record.get("retry"):
                if record["attempts"] > 3:
                    break
                record["attempts"] += 1
    elif record["type"] == "b":
        if record.get("flag") or record.get("priority"):
            return "review"
    return "low"


def this_line_is_far_too_long(record):
    return "prefix-" + record["name"] + "-suffix-" + record["category"] + "-extra-" + record["region"] + "-tail-end-value"
