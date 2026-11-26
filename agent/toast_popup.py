"""
Desktop alert: a small, typeset wanted notice in the dashboard's night palette.

Runs as its own process (launched by sentinel_agent.py) so it is stable and
floats above every window. Drawn with Tk canvas shapes only: no images or
extra fonts needed. It glides up and fades in, a thin timer line drains along
the bottom, and it fades out on its own.

    python toast_popup.py "<title>" "<target>" <score> <level> "<reason>"
"""

import math
import sys
import tkinter as tk
import tkinter.font as tkfont

PAPER = "#13120F"
SHEET = "#1B1A16"
RULE = "#3C3930"
INK = "#ECE6D6"
INK2 = "#C6BFAD"
MUTE = "#8E8775"
BRASS = "#D6AA54"

LEVEL = {
    "critical": ("WANTED", "Dangerous · deal with this now", "#F25C42"),
    "high": ("WANTED", "Likely harmful to this computer", "#EC8E3E"),
    "moderate": ("SOUGHT", "Suspicious · worth a look", "#D8B43E"),
    "low": ("CLEARED", "Checked and found clean", "#68B47E"),
}


def pick(families, *wanted, fallback="Georgia"):
    for w in wanted:
        if w in families:
            return w
    return fallback


def seal(c, cx, cy, r, tone, mono):
    """An engraved seal: two rings, crosshair ticks, hatched centre and a shield glyph."""
    c.create_oval(cx - r, cy - r, cx + r, cy + r, outline=tone, width=2)
    c.create_oval(cx - r + 5, cy - r + 5, cx + r - 5, cy + r - 5, outline=RULE, width=1)
    inner = r * 0.66
    c.create_oval(cx - inner, cy - inner, cx + inner, cy + inner, outline=INK2, width=1)
    # hatching clipped to the inner circle (computed chord by chord)
    step = 4
    for k in range(-int(inner * 2), int(inner * 2), step):
        # lines at -35 degrees: x - y*tan = k
        pts = []
        for t in (-inner, inner):
            x, y = k * 0.5 + t * math.cos(math.radians(35)), t * math.sin(math.radians(35))
            pts.append((x, y))
        (x1, y1), (x2, y2) = pts
        dx, dy = x2 - x1, y2 - y1
        a = dx * dx + dy * dy
        b = 2 * (x1 * dx + y1 * dy)
        cc = x1 * x1 + y1 * y1 - inner * inner
        disc = b * b - 4 * a * cc
        if disc <= 0:
            continue
        s1 = (-b - math.sqrt(disc)) / (2 * a)
        s2 = (-b + math.sqrt(disc)) / (2 * a)
        c.create_line(cx + x1 + dx * s1, cy + y1 + dy * s1, cx + x1 + dx * s2, cy + y1 + dy * s2, fill="#2A2822")
    for ax, ay in ((0, -1), (0, 1), (-1, 0), (1, 0)):
        c.create_line(cx + ax * inner, cy + ay * inner, cx + ax * (inner - 6), cy + ay * (inner - 6), fill=tone, width=2)
    # shield glyph
    s = inner * 0.55
    c.create_polygon(cx - s, cy - s * 0.9, cx + s, cy - s * 0.9, cx + s, cy + s * 0.1, cx, cy + s * 1.05, cx - s, cy + s * 0.1,
                     fill="", outline=INK, width=2, smooth=False)
    c.create_line(cx, cy - s * 0.6, cx, cy + s * 0.5, fill=INK, width=2)
    c.create_text(cx, cy + r - 9, text="SENTINEL", fill=MUTE, font=(mono, 6))


def main():
    title = sys.argv[1] if len(sys.argv) > 1 else "Sentinel"
    target = sys.argv[2] if len(sys.argv) > 2 else "Unknown"
    try:
        score = float(sys.argv[3]) if len(sys.argv) > 3 else 0.0
    except ValueError:
        score = 0.0
    level = (sys.argv[4] if len(sys.argv) > 4 else "low").lower()
    reason = sys.argv[5] if len(sys.argv) > 5 else ""
    word, line, tone = LEVEL.get(level, LEVEL["high"])

    try:
        import winsound
        winsound.MessageBeep(winsound.MB_ICONEXCLAMATION if level in ("critical", "high") else winsound.MB_OK)
    except Exception:
        pass

    root = tk.Tk()
    root.overrideredirect(True)
    root.attributes("-topmost", True)
    try:
        root.attributes("-alpha", 0.0)
    except tk.TclError:
        pass
    families = set(tkfont.families())
    serif = pick(families, "Georgia", "Cambria", "Book Antiqua", "Times New Roman")
    sans = pick(families, "Segoe UI", "Arial", fallback="Arial")
    mono = pick(families, "Consolas", "Cascadia Mono", "Courier New", fallback="Courier New")

    w, h = 440, 196
    sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
    x0, y_final = sw - w - 22, sh - h - 64
    y_start = y_final + 26
    root.geometry(f"{w}x{h}+{x0}+{y_start}")

    c = tk.Canvas(root, width=w, height=h, bg=SHEET, highlightthickness=0)
    c.pack(fill="both", expand=True)

    # frame: hairline border, inner rule, severity rail, registration marks
    c.create_rectangle(0, 0, w - 1, h - 1, outline=INK2, width=1)
    c.create_rectangle(6, 6, w - 7, h - 7, outline=RULE, width=1)
    c.create_rectangle(0, 0, 3, h, fill=tone, outline="")
    for (mx, my, dx, dy) in ((0, 0, 1, 1), (w - 1, h - 1, -1, -1)):
        c.create_line(mx, my, mx + 12 * dx, my, fill=INK, width=2)
        c.create_line(mx, my, mx, my + 12 * dy, fill=INK, width=2)

    # header strip
    c.create_text(20, 22, anchor="w", text="DISPATCH FROM THE MARSHAL", fill=MUTE, font=(mono, 8))
    c.create_oval(w - 112, 19, w - 106, 25, fill=tone, outline="")
    c.create_text(w - 100, 22, anchor="w", text=f"{level.upper()} · {int(score)}", fill=tone, font=(mono, 8, "bold"))
    c.create_line(14, 36, w - 14, 36, fill=RULE)

    seal(c, 62, 96, 42, tone, mono)

    x = 122
    c.create_text(x, 62, anchor="w", text=word, fill=tone, font=(serif, 24, "bold"))
    c.create_text(x, 86, anchor="w", text=line.upper(), fill=MUTE, font=(mono, 7))
    shown = target if len(target) <= 42 else target[:41] + "…"
    c.create_text(x, 106, anchor="w", text=shown, fill=INK, font=(mono, 10, "bold"))
    c.create_text(x, 120, anchor="nw", text=(reason or title)[:150], width=w - x - 22, fill=INK2, font=(sans, 9))

    # bounty bar (fills in) and a draining timer line along the bottom
    c.create_text(20, 160, anchor="w", text="BOUNTY", fill=MUTE, font=(mono, 7))
    c.create_rectangle(70, 158, w - 70, 161, fill="#2A2822", outline="")
    bar = c.create_rectangle(70, 158, 70, 161, fill=tone, outline="")
    c.create_text(w - 20, 160, anchor="e", text=f"{int(score)} / 100", fill=INK2, font=(mono, 8))
    timer = c.create_rectangle(4, h - 4, w - 4, h - 2, fill=BRASS, outline="")
    hint = c.create_text(20, h - 18, anchor="w", text="Click to dismiss · open the dashboard for the case file", fill=MUTE, font=(sans, 8))

    ttl = 16000 if level == "critical" else 9000
    frame_ms = 16
    state = {"t": 0, "closing": False}

    def ease(t):
        return 1 - (1 - t) ** 4

    def intro():
        state["t"] += frame_ms
        p = min(1.0, state["t"] / 520)
        e = ease(p)
        root.geometry(f"{w}x{h}+{x0}+{int(y_start + (y_final - y_start) * e)}")
        try:
            root.attributes("-alpha", 0.97 * e)
        except tk.TclError:
            pass
        fill = 70 + (w - 140) * max(0.0, min(1.0, score / 100)) * ease(min(1.0, state["t"] / 900))
        c.coords(bar, 70, 158, fill, 161)
        if state["t"] < 900:
            root.after(frame_ms, intro)
        else:
            drain(0)

    def drain(elapsed):
        if state["closing"]:
            return
        left = max(0.0, 1 - elapsed / ttl)
        c.coords(timer, 4, h - 4, 4 + (w - 8) * left, h - 2)
        if left <= 0:
            close()
        else:
            root.after(50, drain, elapsed + 50)

    def close(_e=None):
        if state["closing"]:
            return
        state["closing"] = True

        def fade(a):
            try:
                root.attributes("-alpha", a)
            except tk.TclError:
                root.destroy()
                return
            if a <= 0.05:
                root.destroy()
            else:
                root.after(frame_ms, fade, a - 0.08)
        fade(0.97)

    c.bind("<Button-1>", close)
    c.tag_bind(hint, "<Enter>", lambda _e: c.itemconfigure(hint, fill=INK))
    c.tag_bind(hint, "<Leave>", lambda _e: c.itemconfigure(hint, fill=MUTE))
    root.after(10, intro)
    root.mainloop()


if __name__ == "__main__":
    main()
