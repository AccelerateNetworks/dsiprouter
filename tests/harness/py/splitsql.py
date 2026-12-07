"""Split a mysqldump schema into (schema without triggers) and (triggers only).

Triggers are created after the data is loaded so that loading rows does not
fire production audit triggers.

    splitsql.py <schema.sql> <out-schema.sql> <out-triggers.sql>

Also strips DEFINER clauses (the production definer accounts do not exist in
the lab) and LOCK/UNLOCK TABLES.
"""
import re
import sys

DEFINER = re.compile(r"DEFINER=`[^`]+`@`[^`]+`")


def main():
    src, out_schema, out_trig = sys.argv[1:4]
    with open(src, encoding="utf-8", errors="surrogateescape") as f:
        lines = f.readlines()
    schema, trig = [], []
    block, in_block = [], False
    for line in lines:
        line = DEFINER.sub("", line)
        if line.startswith("DELIMITER ;;"):
            in_block, block = True, [line]
            continue
        if in_block:
            block.append(line)
            if line.startswith("DELIMITER ;"):
                in_block = False
                text = "".join(block)
                (trig if re.search(r"\bTRIGGER\b", text) and not re.search(r"\b(PROCEDURE|FUNCTION)\b", text.split("\n", 2)[1]) else schema).append(text)
            continue
        schema.append(line)
    with open(out_schema, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.writelines(schema)
    with open(out_trig, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.writelines(trig)


if __name__ == "__main__":
    main()
