#!/usr/bin/env python3
"""patch_entry.py - keep the __main__ block at the end of the file."""
path = "chhanni.py"
block = 'if __name__ == "__main__":\n    sys.exit(main())\n'
with open(path, encoding="utf-8") as fh:
    text = fh.read()
assert block in text
text = text.replace(block, "", 1).rstrip("\n") + "\n\n\n" + block
with open(path, "w", encoding="utf-8") as fh:
    fh.write(text)
print("moved the entrypoint to the end of the file")
