import tkinter as tk
from tkinter import ttk, scrolledtext
import threading
from scapy.all import sniff, IP, TCP, UDP
from collections import Counter, deque
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from datetime import datetime

# --- Data Stores ---
protocol_counts = Counter()
ip_traffic_counts = Counter()
traffic_history = deque(maxlen=15)
alerts = deque(maxlen=5)
packet_counter = 0
SUSPICIOUS_THRESHOLD = 30

# Protocol color mapping
PROTO_COLORS = {
    'TCP': '#3498db',  # Blue
    'UDP': '#e67e22',  # Orange
    'ICMP': '#e74c3c',  # Red
    'DNS': '#9b59b6',  # Purple
    'ARP': '#2ecc71'  # Green
}


def process_packet(packet):
    global packet_counter
    if packet.haslayer(IP):
        packet_counter += 1

        # Extract basic info
        timestamp = datetime.fromtimestamp(packet.time).strftime('%H:%M:%S')
        src = packet[IP].src
        dst = packet[IP].dst

        # Determine protocol and ports
        sport = "-"
        dport = "-"
        proto_name = packet.sprintf("%IP.proto%")

        if packet.haslayer(TCP):
            proto_name = "TCP"
            sport = packet[TCP].sport
            dport = packet[TCP].dport
        elif packet.haslayer(UDP):
            proto_name = "UDP"
            sport = packet[UDP].sport
            dport = packet[UDP].dport

        protocol_counts[proto_name] += 1
        ip_traffic_counts[src] += 1

        # Store for display
        traffic_history.appendleft((packet_counter, timestamp, src, sport, dst, dport, proto_name))

        # Detection
        if ip_traffic_counts[src] == SUSPICIOUS_THRESHOLD:
            alerts.appendleft(f"[{timestamp}] 🚨 ALERT: {src}")


# --- GUI ---
def update_gui():
    for i in traffic_tree.get_children(): traffic_tree.delete(i)
    for entry in traffic_history:
        traffic_tree.insert("", "end", values=entry)

    alert_text.delete(1.0, tk.END)
    for alert in alerts:
        alert_text.insert(tk.END, alert + "\n")

    ax.clear()
    if protocol_counts:
        # Create list of colors based on the protocol names
        colors = [PROTO_COLORS.get(p, 'gray') for p in protocol_counts.keys()]
        ax.bar(protocol_counts.keys(), protocol_counts.values(), color=colors)
        ax.set_title("Traffic Distribution by Protocol", fontsize=10)
    canvas.draw()

    root.after(1000, update_gui)


# --- UI Setup ---
root = tk.Tk()
root.title("NetVision Pro v3.0")
root.geometry("950x750")  # Expanded for columns
style = ttk.Style()
style.theme_use('clam')

# Frame: Alerts
alert_frame = ttk.LabelFrame(root, text="Security Alerts", padding=5)
alert_frame.pack(fill=tk.X, padx=10, pady=5)
alert_text = scrolledtext.ScrolledText(alert_frame, height=3, width=70, fg="red")
alert_text.pack(fill=tk.X)

# Frame: Traffic Flow
traffic_frame = ttk.LabelFrame(root, text="Live Traffic Flow", padding=5)
traffic_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
columns = ('id', 'time', 'src', 'sport', 'dst', 'dport', 'proto')
traffic_tree = ttk.Treeview(traffic_frame, columns=columns, show='headings', height=10)
traffic_tree.heading('id', text='#')
traffic_tree.heading('time', text='Time')
traffic_tree.heading('src', text='Src IP')
traffic_tree.heading('sport', text='Src Port')
traffic_tree.heading('dst', text='Dst IP')
traffic_tree.heading('dport', text='Dst Port')
traffic_tree.heading('proto', text='Proto')
traffic_tree.column('id', width=40)
traffic_tree.column('sport', width=60)
traffic_tree.column('dport', width=60)
traffic_tree.column('proto', width=60)
traffic_tree.pack(fill=tk.BOTH, expand=True)

# Frame: Graph
graph_frame = ttk.Frame(root, padding=5)
graph_frame.pack(fill=tk.X)
fig, ax = plt.subplots(figsize=(8, 3))
canvas = FigureCanvasTkAgg(fig, master=graph_frame)
canvas.get_tk_widget().pack()

threading.Thread(target=lambda: sniff(prn=process_packet, store=False), daemon=True).start()

root.after(1000, update_gui)
root.mainloop()