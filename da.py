import os
import json
import sqlite3
import threading
import warnings
import urllib.request
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
from matplotlib.animation import FuncAnimation
from matplotlib.widgets import Slider

warnings.filterwarnings("ignore", message=".*Glyph.*missing.*", category=UserWarning)
warnings.filterwarnings("ignore", message=".*findfont.*", category=UserWarning)

DB_FILE = "honeypot.db"

# --- Palette ---
BG_COLOR     = "#0D1117"
CARD_COLOR   = "#161B22"
BORDER_COLOR = "#30363D"
TEXT_COLOR   = "#E6EDF0"
ACCENT_GRAY  = "#8B949E"
IP_COLOR     = "#58A6FF"
PROFILE_COLORS = ["#FF5252", "#FF7B72", "#FFA657", "#F2EA7E", "#7EE787", "#D2A8FF"]

# --- Geo enrichment ---
GEO_CACHE = {}
GEO_LOCK  = threading.Lock()

THREAT_LEVELS = {
    "tor exit":     "CRITICAL",
    "tor":          "CRITICAL",
    "noyan abr":    "CRITICAL",
    "vpn":          "HIGH",
    "chinanet":     "HIGH",
    "telegram":     "HIGH",
    "yandex":       "MEDIUM",
    "hetzner":      "MEDIUM",
    "ovh":          "MEDIUM",
    "digitalocean": "MEDIUM",
    "linode":       "LOW",
    "akamai":       "LOW",
    "cloudflare":   "LOW",
    "amazon":       "LOW",
    "google":       "LOW",
}

THREAT_COLORS = {
    "CRITICAL": "#FF5252",
    "HIGH":     "#FFA657",
    "MEDIUM":   "#F2EA7E",
    "LOW":      "#7EE787",
    "UNKNOWN":  "#8B949E",
}

def assess_threat(isp: str) -> str:
    isp_lower = isp.lower()
    for keyword, level in THREAT_LEVELS.items():
        if keyword in isp_lower:
            return level
    return "UNKNOWN"

def enrich_ip(ip: str) -> dict:
    with GEO_LOCK:
        if ip in GEO_CACHE:
            return GEO_CACHE[ip]

    # Skip RFC-1918 / loopback ranges — no geo lookup needed
    if ip.startswith(("10.", "192.168.", "127.", "172.16.", "172.17.",
                      "172.18.", "172.19.", "172.20.", "172.21.", "172.22.",
                      "172.23.", "172.24.", "172.25.", "172.26.", "172.27.",
                      "172.28.", "172.29.", "172.30.", "172.31.")):
        result = {
            "country": "Private", "regionName": "LAN", "city": "Internal",
            "isp": "Private Network", "lat": 0.0, "lon": 0.0, "threat": "LOW"
        }
        with GEO_LOCK:
            GEO_CACHE[ip] = result
        return result

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,lat,lon"
        with urllib.request.urlopen(url, timeout=4) as resp:
            data = json.loads(resp.read().decode())
        if data.get("status") == "success":
            data["threat"] = assess_threat(data.get("isp", ""))
            with GEO_LOCK:
                GEO_CACHE[ip] = data
            return data
    except Exception as e:
        print(f"[-] Geo lookup failed for {ip}: {e}")

    fallback = {
        "country": "Unknown", "regionName": "Unknown", "city": "Unknown",
        "isp": "Unknown", "lat": 0.0, "lon": 0.0, "threat": "UNKNOWN"
    }
    with GEO_LOCK:
        GEO_CACHE[ip] = fallback
    return fallback

def prefetch_geo_async(ip_list: list):
    """Non-blocking background enrichment for a batch of IPs."""
    def worker():
        for ip in ip_list:
            enrich_ip(ip)
    threading.Thread(target=worker, daemon=True).start()

# --- Global cache to avoid redundant DB queries ---
LAST_DB_MTIME  = 0
CACHED_TELEMETRY = (0, 0, {}, [], [])
LAST_SLIDER_VAL  = None

# --- Matplotlib global settings ---
plt.rcParams['text.color']        = TEXT_COLOR
plt.rcParams['axes.labelcolor']   = ACCENT_GRAY
plt.rcParams['xtick.color']       = ACCENT_GRAY
plt.rcParams['ytick.color']       = ACCENT_GRAY

# --- Figure & grid (4 rows now) ---
fig = plt.figure(figsize=(13, 10.5), facecolor=BG_COLOR)
fig.canvas.manager.set_window_title('Honeypot Threat Intelligence Stream Engine (SQLite + Geo)')

gs = fig.add_gridspec(
    4, 2,
    height_ratios=[0.4, 1.4, 1.2, 1.1],
    hspace=0.50, wspace=0.25
)

ax_stat_conns = fig.add_subplot(gs[0, 0], facecolor=CARD_COLOR)
ax_stat_cmds  = fig.add_subplot(gs[0, 1], facecolor=CARD_COLOR)
ax_bar_users  = fig.add_subplot(gs[1, 0], facecolor=CARD_COLOR)
ax_feed_ips   = fig.add_subplot(gs[1, 1], facecolor=CARD_COLOR)
ax_table_cmds = fig.add_subplot(gs[2, :], facecolor=CARD_COLOR)
ax_geo        = fig.add_subplot(gs[3, :], facecolor=CARD_COLOR)

# --- Custom scrollbar slider for command pane ---
ax_slider = fig.add_axes([0.952, 0.245, 0.007, 0.18], facecolor=CARD_COLOR)
for spine in ax_slider.spines.values():
    spine.set_visible(False)

cmd_slider = Slider(
    ax=ax_slider, label='', valmin=0, valmax=1, valinit=1,
    orientation='vertical', color='none', initcolor='none'
)
cmd_slider.valtext.set_visible(False)
ax_slider.set_visible(False)

if hasattr(cmd_slider, 'thumb'):
    cmd_slider.thumb.set_visible(False)
    cmd_slider.thumb.set_alpha(0.0)
    cmd_slider.thumb.set_markersize(0)
    cmd_slider.thumb.set_marker('None')
    cmd_slider.thumb.draw = lambda renderer: None

track_bg = plt.Rectangle((0.35, 0), 0.3, 1, facecolor='#21262D', edgecolor='none', zorder=1)
ax_slider.add_patch(track_bg)
thumb = plt.Rectangle((0.1, 0), 0.8, 0.25, facecolor='#484F58', edgecolor='none', zorder=2)
ax_slider.add_patch(thumb)

def update_thumb(val):
    valmax = cmd_slider.valmax
    valmin = cmd_slider.valmin
    total_range = valmax - valmin if valmax > valmin else 1.0
    track_bg.set_bounds(0.35, valmin, 0.3, total_range)
    thumb_height = max(total_range * 0.25, 0.25)
    norm_val = (val - valmin) / total_range if total_range > 0 else 0.5
    y = valmin + norm_val * (total_range - thumb_height)
    thumb.set_bounds(0.1, y, 0.8, thumb_height)

def on_slider_change(val):
    fig.canvas.draw_idle()

cmd_slider.on_changed(on_slider_change)

# --- Database query ---
def query_database_telemetry():
    if not os.path.exists(DB_FILE):
        return 0, 0, {}, [], []
    try:
        conn   = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()

        cursor.execute("SELECT COUNT(*) FROM sessions")
        total_connections = cursor.fetchone()[0]

        cursor.execute("SELECT COUNT(*) FROM commands")
        total_commands = cursor.fetchone()[0]

        cursor.execute("""
            SELECT username, COUNT(*) as frequency
            FROM sessions
            GROUP BY username
            ORDER BY frequency DESC
            LIMIT 5
        """)
        top_users = {row[0]: row[1] for row in cursor.fetchall()}

        cursor.execute("""
            SELECT command_string, COUNT(*) as frequency
            FROM commands
            GROUP BY command_string
            ORDER BY frequency DESC
            LIMIT 100
        """)
        all_cmds = cursor.fetchall()

        cursor.execute("""
            SELECT 'AUTH' as type, ip, timestamp,
                   'User: [' || username || '] | Password: [' || password || ']' as msg, id
            FROM sessions
            UNION ALL
            SELECT 'CMD' as type, s.ip, c.timestamp,
                   '[In ' || c.working_dir || ']: ' || c.command_string as msg, c.id
            FROM commands c
            JOIN sessions s ON c.session_id = s.id
            ORDER BY timestamp DESC, id DESC
            LIMIT 5
        """)
        recent_activity = [(row[1], row[0], row[3]) for row in cursor.fetchall()][::-1]

        conn.close()
        return total_connections, total_commands, top_users, all_cmds, recent_activity
    except Exception as e:
        print(f"[-] Database query error: {e}")
        return 0, 0, {}, [], []

# --- Panel renderers ---
def render_metric_card(ax, value, label):
    ax.clear()
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_color(BORDER_COLOR)
    ax.text(0.5, 0.55, str(value),  ha='center', va='center',
            fontsize=26, fontweight='bold', color='#58A6FF')
    ax.text(0.5, 0.15, label,       ha='center', va='center',
            fontsize=9,  fontweight='bold', color=ACCENT_GRAY)


def render_geo_panel(ax, recent_ips: list):
    ax.clear()
    ax.set_xticks([])
    ax.set_yticks([])
    for spine in ax.spines.values():
        spine.set_color(BORDER_COLOR)

    ax.text(0.02, 0.91,
            "GEO THREAT INTELLIGENCE  ·  REAL-TIME ORIGIN ENRICHMENT",
            fontsize=10, fontweight='bold', color=TEXT_COLOR,
            transform=ax.transAxes)

    if not recent_ips:
        ax.text(0.5, 0.45, "Waiting for attacker IP data...",
                ha='center', va='center', fontsize=10, color=ACCENT_GRAY,
                transform=ax.transAxes)
        return

    # Kick off background fetches for anything not yet cached
    uncached = [ip for ip in recent_ips if ip not in GEO_CACHE]
    if uncached:
        prefetch_geo_async(uncached)

    # Column headers
    headers  = ["IP ADDRESS",  "COUNTRY", "REGION", "CITY", "ISP",   "THREAT"]
    col_x    = [0.02,           0.17,      0.33,     0.47,   0.62,    0.87]
    ax.plot([0.01, 0.99], [0.76, 0.76], color=BORDER_COLOR, linewidth=0.8,
            transform=ax.transAxes, clip_on=False)
    for hdr, cx in zip(headers, col_x):
        ax.text(cx, 0.80, hdr, fontsize=8, fontweight='bold',
                color=ACCENT_GRAY, transform=ax.transAxes)

    y    = 0.63
    seen = []
    for ip in recent_ips:
        if ip in seen:
            continue
        seen.append(ip)
        geo = GEO_CACHE.get(ip)

        if geo is None:
            ax.text(col_x[0], y, ip,
                    fontsize=9, fontfamily='monospace', color=IP_COLOR,
                    transform=ax.transAxes)
            ax.text(col_x[1], y, "fetching…",
                    fontsize=9, color=ACCENT_GRAY, transform=ax.transAxes)
            y -= 0.13
            if y < 0.02:
                break
            continue

        threat_color = THREAT_COLORS.get(geo.get("threat", "UNKNOWN"), ACCENT_GRAY)

        ax.text(col_x[0], y, ip,
                fontsize=9, fontfamily='monospace', color=IP_COLOR,
                transform=ax.transAxes)
        ax.text(col_x[1], y, geo.get("country",    "?")[:18],
                fontsize=9, color=TEXT_COLOR, transform=ax.transAxes)
        ax.text(col_x[2], y, geo.get("regionName", "?")[:18],
                fontsize=9, color=TEXT_COLOR, transform=ax.transAxes)
        ax.text(col_x[3], y, geo.get("city",        "?")[:16],
                fontsize=9, color=TEXT_COLOR, transform=ax.transAxes)
        ax.text(col_x[4], y, geo.get("isp",         "?")[:24],
                fontsize=9, fontfamily='monospace', color=ACCENT_GRAY,
                transform=ax.transAxes)

        threat_label = geo.get("threat", "UNKNOWN")
        ax.text(col_x[5] + 0.005, y, f"  {threat_label}  ",
                fontsize=8.5, fontweight='bold', color=threat_color,
                bbox=dict(
                    boxstyle="round,pad=0.18",
                    facecolor=threat_color + "28",
                    edgecolor=threat_color,
                    linewidth=0.8
                ),
                transform=ax.transAxes)

        y -= 0.13
        if y < 0.02:
            break


# --- Main animation update ---
def update_dashboard(frame):
    global LAST_DB_MTIME, CACHED_TELEMETRY, LAST_SLIDER_VAL

    db_exists    = os.path.exists(DB_FILE)
    current_mtime = os.path.getmtime(DB_FILE) if db_exists else 0

    db_changed     = (current_mtime != LAST_DB_MTIME)
    slider_changed = (cmd_slider.val != LAST_SLIDER_VAL)

    if not db_changed and not slider_changed and LAST_DB_MTIME != 0:
        return

    if db_changed:
        LAST_DB_MTIME    = current_mtime
        CACHED_TELEMETRY = query_database_telemetry()

    LAST_SLIDER_VAL = cmd_slider.val
    total_conns, total_cmds, user_data, cmd_data, feed_data = CACHED_TELEMETRY

    # 1 — Metric cards
    render_metric_card(ax_stat_conns, total_conns, "TOTAL SYSTEM PENETRATIONS (BRUTEFORCE)")
    render_metric_card(ax_stat_cmds,  total_cmds,  "INTERCEPTED SANDBOX EXPLOIT STRINGS")

    # 2 — Top targeted accounts bar chart
    ax_bar_users.clear()
    for spine in ax_bar_users.spines.values():
        spine.set_color(BORDER_COLOR)

    if not user_data:
        ax_bar_users.text(0.5, 0.5, "Awaiting SQLite database records...",
                          ha='center', va='center', fontsize=10, color=ACCENT_GRAY)
        ax_bar_users.set_axis_off()
    else:
        ax_bar_users.set_axis_on()
        usernames   = list(user_data.keys())[::-1]
        counts      = list(user_data.values())[::-1]
        bar_colors  = [PROFILE_COLORS[i % len(PROFILE_COLORS)] for i in range(len(usernames))]
        bars        = ax_bar_users.bar(usernames, counts, color=bar_colors,
                                       edgecolor=BORDER_COLOR, width=0.4)
        ax_bar_users.set_title("MOST TARGETED SYSTEM ACCOUNTS",
                               fontsize=10, fontweight='bold', pad=12, loc='left')
        ax_bar_users.set_ylabel('Total Entry Count Frequency', fontsize=9, color=ACCENT_GRAY)
        ax_bar_users.yaxis.set_major_locator(mticker.MaxNLocator(integer=True))
        ax_bar_users.yaxis.grid(True, linestyle=':', alpha=0.15, color=ACCENT_GRAY)
        ax_bar_users.set_axisbelow(True)
        for bar in bars:
            h = bar.get_height()
            ax_bar_users.text(bar.get_x() + bar.get_width() / 2., h + 0.1,
                              f'{int(h)} entries', ha='center', va='bottom',
                              fontsize=8.5, fontweight='bold', color=TEXT_COLOR)

    # 3 — Live activity feed
    ax_feed_ips.clear()
    ax_feed_ips.set_xticks([])
    ax_feed_ips.set_yticks([])
    for spine in ax_feed_ips.spines.values():
        spine.set_color(BORDER_COLOR)

    ax_feed_ips.text(0.04, 0.88, "LIVE NETWORK STREAM PIPELINE (SQLITE)",
                     fontsize=10, fontweight='bold', color=TEXT_COLOR)

    if not feed_data:
        ax_feed_ips.text(0.5, 0.5, "Listening for relational database logs...",
                         ha='center', va='center', fontsize=10, color=ACCENT_GRAY)
    else:
        y_pos = 0.68
        for ip, event_type, msg in reversed(feed_data):
            tag       = "[AUTH]" if event_type == "AUTH" else "[CMD]"
            tag_color = "#FF7B72" if tag == "[AUTH]" else "#D2A8FF"
            ax_feed_ips.text(0.04, y_pos, ip,  fontsize=9.5, fontfamily='monospace',
                             fontweight='bold', color=IP_COLOR)
            ax_feed_ips.text(0.34, y_pos, tag, fontsize=9, fontfamily='monospace',
                             fontweight='bold', color=tag_color)
            ax_feed_ips.text(0.52, y_pos, msg, fontsize=9, fontfamily='monospace',
                             color=TEXT_COLOR)
            y_pos -= 0.14

    # 4 — Command telemetry with scrollbar
    ax_table_cmds.clear()
    ax_table_cmds.set_xticks([])
    ax_table_cmds.set_yticks([])
    for spine in ax_table_cmds.spines.values():
        spine.set_color(BORDER_COLOR)

    ax_table_cmds.text(0.02, 0.88, "REAL-TIME COMMAND TELEMETRY RECORD",
                       fontsize=10, fontweight='bold', color=TEXT_COLOR)

    if not cmd_data:
        ax_table_cmds.text(0.5, 0.4, "Waiting for database execution logs...",
                           ha='center', va='center', fontsize=10, color=ACCENT_GRAY)
        ax_slider.set_visible(False)
    else:
        total_unique_cmds = len(cmd_data)
        scroll_info = ""

        if total_unique_cmds <= 5:
            ax_slider.set_visible(False)
            display_cmds = cmd_data
        else:
            ax_slider.set_visible(True)
            max_start = total_unique_cmds - 5
            if cmd_slider.valmax != max_start:
                cmd_slider.valmax = max_start
                ax_slider.set_ylim(0, max_start)
                if cmd_slider.val > max_start:
                    cmd_slider.set_val(max_start)
            current_val = cmd_slider.val
            start_idx   = int(max_start - current_val)
            start_idx   = max(0, min(start_idx, max_start))
            display_cmds = cmd_data[start_idx: start_idx + 5]
            scroll_info  = (f"[^v] SCROLLBAR ACTIVE  "
                            f"(Showing {start_idx + 1}–{start_idx + len(display_cmds)} "
                            f"of {total_unique_cmds})")
            update_thumb(current_val)

        if scroll_info:
            ax_table_cmds.text(0.35, 0.88, f"|  {scroll_info}",
                               fontsize=8.5, fontweight='bold', color=ACCENT_GRAY)

        ax_table_cmds.text(0.05, 0.72, "COMMAND STRING INTERCEPTED",
                           fontsize=9, fontweight='bold', color=ACCENT_GRAY)
        ax_table_cmds.text(0.85, 0.72, "EXECUTION COUNT",
                           fontsize=9, fontweight='bold', color=ACCENT_GRAY)
        ax_table_cmds.axhline(0.64, color=BORDER_COLOR, linewidth=1,
                              xmin=0.02, xmax=0.98)

        y_pos = 0.48
        for command, frequency in display_cmds:
            display_cmd = command if len(command) <= 75 else f"{command[:72]}..."
            ax_table_cmds.text(0.05, y_pos, f"❯  {display_cmd}",
                               fontsize=9.5, fontfamily='monospace', color='#7EE787')
            ax_table_cmds.text(0.85, y_pos, f"{frequency}x",
                               fontsize=9.5, fontweight='bold',
                               fontfamily='monospace', color=TEXT_COLOR)
            y_pos -= 0.12

    # 5 — Geo threat intelligence panel
    geo_ips = list(dict.fromkeys([entry[0] for entry in feed_data]))
    render_geo_panel(ax_geo, geo_ips)


ani = FuncAnimation(fig, update_dashboard, cache_frame_data=False, interval=500)
plt.subplots_adjust(top=0.96, bottom=0.03, left=0.05, right=0.95)
plt.show()