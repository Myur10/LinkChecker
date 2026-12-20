import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import requests
import qrcode
from PIL import Image, ImageTk
from io import BytesIO
from urllib.parse import urlparse
import csv
import threading

history_data = []

def check_url():
    url = entry_url.get().strip()
    if not url:
        messagebox.showwarning("Внимание", "Введите ссылку!")
        return

    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    btn_check.config(state="disabled")
    lbl_result.config(text="⏳ Проверяю...", fg="blue")
    lbl_domain.config(text="")
    lbl_qr.config(image="")
    root.update()

    threading.Thread(target=worker_check, args=(url,), daemon=True).start()

def worker_check(url):
    domain = urlparse(url).netloc
    lbl_domain.config(text=f"Домен: {domain}")

    try:
        real_url = url
        try:
            head_resp = requests.head(url, allow_redirects=True, timeout=4)
            if head_resp.url and head_resp.url != url:
                real_url = head_resp.url
                lbl_result.config(text=f"🔄 Ссылка сокращена → {real_url}\n⏳ Проверяю...", fg="blue")
        except Exception:
            pass

        api_url = "https://scamatrix.com/api/v1/scan"
        response = requests.post(api_url, json={"input": real_url}, timeout=15)

        if response.status_code == 429:
            lbl_result.config(text="⏳ Лимит запросов исчерпан. Попробуйте позже.", fg="orange")
            return
        if response.status_code != 200:
            lbl_result.config(text=f"❌ Ошибка сервера: {response.status_code}", fg="red")
            return

        data = response.json()

        if data.get("result") is True:
            matches = data.get("matches", [])
            feed = matches[0].get("feed", "неизвестный источник") if matches else "база угроз"
            lbl_result.config(text=f"🚨 ОПАСНО! Источник: {feed}", fg="red")
            add_history(domain, real_url, "🚨 Опасно")
        else:
            lbl_result.config(text="✅ БЕЗОПАСНО! Угроз не найдено.", fg="green")
            add_history(domain, real_url, "✅ Безопасно")
            show_qr(real_url)

    except requests.exceptions.Timeout:
        lbl_result.config(text="❌ Сервер не ответил вовремя.", fg="red")
    except Exception as e:
        lbl_result.config(text=f"❌ Ошибка подключения: {e}", fg="red")
    finally:
        btn_check.config(state="normal")

def add_history(domain, url, status):
    history_data.append({"Домен": domain, "Ссылка": url, "Статус": status})
    tree.insert("", tk.END, values=(domain, url, status))

def show_qr(url):
    qr = qrcode.QRCode(box_size=4, border=2)
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white").convert("RGB")
    img = img.resize((140, 140))
    photo = ImageTk.PhotoImage(img)
    lbl_qr.config(image=photo)
    lbl_qr.image = photo

def export_csv():
    if not history_data:
        messagebox.showinfo("Инфо", "История пуста.")
        return
    file_path = filedialog.asksaveasfilename(
        defaultextension=".csv",
        filetypes=[("CSV файл", "*.csv")],
        initialfile="security_report.csv"
    )
    if not file_path:
        return
    with open(file_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=["Домен", "Ссылка", "Статус"], delimiter=";")
        writer.writeheader()
        writer.writerows(history_data)
    messagebox.showinfo("Готово", "Отчет сохранен!")

def clear_history():
    history_data.clear()
    for item in tree.get_children():
        tree.delete(item)
    lbl_result.config(text="История очищена", fg="gray")
    lbl_qr.config(image="")

# --- Главное окно ---
root = tk.Tk()
root.title("🛡️ Проверка безопасности ссылок")
root.geometry("720x560")
root.resizable(False, False)

frame_top = tk.Frame(root)
frame_top.pack(pady=10)

tk.Label(frame_top, text="Введите ссылку:", font=("Arial", 11)).pack(side=tk.LEFT, padx=5)
entry_url = tk.Entry(frame_top, width=48, font=("Arial", 11))
entry_url.pack(side=tk.LEFT, padx=5)

btn_check = tk.Button(root, text="Проверить", bg="#2b7a78", fg="white", font=("Arial", 11, "bold"), width=20, command=check_url)
btn_check.pack(pady=5)

lbl_domain = tk.Label(root, text="", font=("Arial", 10), fg="gray")
lbl_domain.pack()

lbl_result = tk.Label(root, text="Введите ссылку и нажмите «Проверить»", font=("Arial", 12, "bold"), fg="gray")
lbl_result.pack(pady=10)

lbl_qr = tk.Label(root)
lbl_qr.pack(pady=5)

frame_hist = tk.Frame(root)
frame_hist.pack(fill=tk.BOTH, expand=True, padx=15, pady=5)

columns = ("Домен", "Ссылка", "Статус")
tree = ttk.Treeview(frame_hist, columns=columns, show="headings", height=8)
tree.heading("Домен", text="Домен")
tree.heading("Ссылка", text="Ссылка")
tree.heading("Статус", text="Статус")
tree.column("Домен", width=130)
tree.column("Ссылка", width=400)
tree.column("Статус", width=110)
tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

scrollbar = ttk.Scrollbar(frame_hist, orient=tk.VERTICAL, command=tree.yview)
tree.configure(yscroll=scrollbar.set)
scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

frame_btns = tk.Frame(root)
frame_btns.pack(pady=8)
tk.Button(frame_btns, text="📥 Скачать отчет (CSV)", command=export_csv).pack(side=tk.LEFT, padx=5)
tk.Button(frame_btns, text="🗑️ Очистить историю", command=clear_history).pack(side=tk.LEFT, padx=5)

root.mainloop()