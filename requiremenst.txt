import streamlit as st
import requests
import qrcode
from io import BytesIO
from urllib.parse import urlparse
import csv
import io

# --- 1. НАСТРОЙКА СТРАНИЦЫ ---
st.set_page_config(page_title="Безопасность ссылок", page_icon="🛡️", layout="wide")

if 'history' not in st.session_state:
    st.session_state.history = []

# --- 2. КЭШИРОВАНИЕ (Защита лимитов API) ---
# Эта функция запоминает результаты на 1 час (ttl=3600)
@st.cache_data(ttl=3600, show_spinner=False)
def fetch_url_status(url_to_check):
    api_url = "https://scamatrix.com/api/v1/scan"
    response = requests.post(api_url, json={"input": url_to_check}, timeout=15)
    if response.status_code == 200:
        return response.json()
    return None

# --- 3. БОКОВАЯ ПАНЕЛЬ ---
with st.sidebar:
    st.header("📊 Статистика сессии")
    
    # Считаем метрики на основе истории
    total = len(st.session_state.history)
    safe = sum(1 for item in st.session_state.history if "Безопасно" in item["Статус"])
    danger = sum(1 for item in st.session_state.history if "Опасно" in item["Статус"])
    
    # Выводим красивые карточки
    st.metric(label="Всего проверено", value=total)
    col_a, col_b = st.columns(2)
    col_a.metric(label="Опасно", value=danger, delta_color="inverse")
    col_b.metric(label="Безопасно", value=safe)
    
    st.divider()
    if st.button("🗑️ Очистить историю", use_container_width=True):
        st.session_state.history = []
        st.rerun()

# --- 4. ОСНОВНОЙ ИНТЕРФЕЙС ---
st.title("🛡️ Сканер безопасности ссылок")
st.write("Проверьте подозрительные ссылки перед переходом.")

# Сворачиваемая инструкция
with st.expander("ℹ️ Как это работает?"):
    st.write("""
    1. Программа извлекает домен из ссылки.
    2. Если ссылка короткая (bit.ly и т.д.), она автоматически расшифровывается.
    3. Проверяется по базе фишинга и вредоносного ПО (ScaMatrix API).
    4. Для безопасных ссылок генерируется QR-код.
    """)

# Ввод данных в две колонки
col1, col2 = st.columns([2, 1])
with col1:
    user_urls = st.text_area("Введите ссылки (каждую с новой строки):", height=130, placeholder="https://example.com\nhttps://bit.ly/suspicious")
with col2:
    uploaded_file = st.file_uploader("Или загрузите файл (.txt):", type=["txt"])

# --- 5. ЛОГИКА ПРОВЕРКИ ---
if st.button("Начать проверку", type="primary", use_container_width=True):
    urls_to_check = []
    
    if user_urls.strip():
        urls_to_check.extend([u.strip() for u in user_urls.split('\n') if u.strip()])
    if uploaded_file is not None:
        urls_to_check.extend([u.strip() for u in uploaded_file.getvalue().decode("utf-8").split('\n') if u.strip()])

    if not urls_to_check:
        st.warning("⚠️ Введите ссылки или загрузите файл!")
    else:
        for original_url in urls_to_check:
            if not original_url.startswith(('http://', 'https://')):
                original_url = 'http://' + original_url
                
            domain = urlparse(original_url).netloc
            
            st.markdown(f"### 🔍 Проверка: `{domain}`")
            st.text(f"Адрес: {original_url}")

            with st.spinner("⏳ Анализ..."):
                try:
                    # Шаг 1: Расшифровка коротких ссылок
                    real_url = original_url
                    try:
                        head_resp = requests.head(original_url, allow_redirects=True, timeout=3)
                        if head_resp.url != original_url:
                            real_url = head_resp.url
                            st.info(f"🔄 Реальный адрес: `{real_url}`")
                    except:
                        pass 

                    # Шаг 2: Проверка (используем функцию с кэшем)
                    data = fetch_url_status(real_url)

                    if data is None:
                        st.error("❌ Ошибка API. Попробуйте позже.")
                    else:
                        if data.get("result") is True:
                            matches = data.get("matches", [])
                            # Пытаемся достать подробности угрозы
                            feed = matches[0].get("feed", "Неизвестно") if matches else "База данных"
                            threat_type = matches[0].get("threat", "malware") if matches else "угроза"
                            
                            st.error(f"🚨 **ОПАСНО!**\nТип: `{threat_type}`\nИсточник: {feed}")
                            st.session_state.history.append({"Домен": domain, "Ссылка": real_url, "Статус": "🚨 Опасно"})
                        else:
                            st.success("✅ **БЕЗОПАСНО!** Ссылка чистая.")
                            st.session_state.history.append({"Домен": domain, "Ссылка": real_url, "Статус": "✅ Безопасно"})
                            
                            # QR-код
                            qr = qrcode.QRCode(box_size=4, border=2)
                            qr.add_data(real_url)
                            qr.make(fit=True)
                            img = qr.make_image(fill_color="black", back_color="white")
                            buf = BytesIO()
                            img.save(buf)
                            st.image(buf.getvalue(), caption="QR-код безопасной ссылки", width=120)

                except Exception as e:
                    st.error(f"❌ Ошибка: {e}")
            
            st.divider()

# --- 6. ВЫВОД ИСТОРИИ И ЭКСПОРТ ---
if st.session_state.history:
    st.subheader("📜 История проверок")
    st.table(st.session_state.history)
    
def convert_to_csv(data):
    csv_buffer = io.StringIO()
    writer = csv.DictWriter(
        csv_buffer,
        fieldnames=["Домен", "Ссылка", "Статус"],
        delimiter=';'
    )
    writer.writeheader()
    writer.writerows(data)
    # Превращаем строку в байты для скачивания
    return csv_buffer.getvalue().encode('utf-8-sig')