# ╭───𓆩🛡️𓆪───╮

import logging
import requests
import json
import random
import asyncio
from datetime import datetime, time
from telegram import Update, InlineKeyboardMarkup, InlineKeyboardButton, ReplyKeyboardMarkup, KeyboardButton
from telegram.ext import Application, CommandHandler, MessageHandler, filters, ContextTypes, CallbackQueryHandler

# --- الإعدادات الأساسية ---
logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s", level=logging.INFO
)
logger = logging.getLogger(__name__)

# --- ملف تخزين المستخدمين ---
USERS_FILE = "quran_bot_users.json"

# --- البيانات الثابتة (لم تتغير) ---
SURA_NAMES = [
    "الفاتحة", "البقرة", "آل عمران", "النساء", "المائدة", "الأنعام", "الأعراف", "الأنفال",
    "التوبة", "يونس", "هود", "يوسف", "الرعد", "ابراهيم", "الحجر", "النحل", "الإسراء",
    "الكهف", "مريم", "طه", "الأنبياء", "الحج", "المؤمنون", "النور", "الفرقان", "الشعراء",
    "النمل", "القصص", "العنكبوت", "الروم", "لقمان", "السجدة", "الأحزاب", "سبأ", "فاطر",
    "يس", "الصافات", "ص", "الزمر", "غافر", "فصلت", "الشورى", "الزخرف", "الدخان",
    "الجاثية", "الأحقاف", "محمد", "الفتح", "الحجرات", "ق", "الذاريات", "الطور", "النجم",
    "القمر", "الرحمن", "الواقعة", "الحديد", "المجادلة", "الحشر", "الممتحنة", "الصف",
    "الجمعة", "المنافقون", "التغابن", "الطلاق", "التحريم", "الملك", "القلم", "الحاقة",
    "المعارج", "نوح", "الجن", "المزمل", "المدثر", "القيامة", "الانسان", "المرسلات",
    "النبإ", "النازعات", "عبس", "التكوير", "الإنفطار", "المطففين", "الإنشقاق", "البروج",
    "الطارق", "الأعلى", "الغاشية", "الفجر", "البلد", "الشمس", "الليل", "الضحى", "الشرح",
    "التين", "العلق", "القدر", "البينة", "الزلزلة", "العاديات", "القارعة", "التكاثر",
    "العصر", "الهمزة", "الفيل", "قريش", "الماعون", "الكوثر", "الكافرون", "النصر",
    "المسد", "الإخلاص", "الفلق", "الناس"
]
SURA_AYAH_COUNT = [7, 286, 200, 176, 120, 165, 206, 75, 129, 109, 123, 111, 43, 52, 99, 128, 111, 110, 98, 135, 112, 78, 118, 64, 77, 227, 93, 88, 69, 60, 34, 30, 73, 54, 45, 83, 182, 88, 75, 85, 54, 53, 89, 59, 37, 35, 38, 29, 18, 45, 60, 49, 62, 55, 78, 96, 29, 22, 24, 13, 14, 11, 11, 18, 12, 12, 30, 52, 52, 44, 28, 28, 20, 56, 40, 31, 50, 40, 46, 42, 29, 19, 36, 25, 22, 17, 19, 26, 30, 20, 15, 21, 11, 8, 8, 19, 5, 8, 8, 11, 11, 8, 3, 9, 5, 4, 7, 3, 6, 3, 5, 4, 5, 6]

READERS = {
    "عبد الباسط (مرتل)": "ar.abdulbasitmurattal", "مشاري راشد العفاسي": "ar.alafasy",
    "محمود خليل الحصري": "ar.husary", "أحمد بن علي العجمي": "ar.ahmedajamy",
    "سعود الشريم": "ar.saoodshuraym", "ماهر المعيقلي": "ar.mahermuaiqly",
}
AZKAR_DATA = {
    "sabah": [{"zekr": "آية الكرسي...", "count": "مرة واحدة"}, {"zekr": "المعوذات...", "count": "ثلاث مرات"}],
    "masaa": [{"zekr": "آية الكرسي...", "count": "مرة واحدة"}, {"zekr": "المعوذات...", "count": "ثلاث مرات"}]
}

# --- دوال إدارة المستخدمين ---
def load_users():
    try:
        with open(USERS_FILE, 'r') as f:
            return set(json.load(f))
    except (FileNotFoundError, json.JSONDecodeError):
        return set()

def save_user(user_id):
    users = load_users()
    if user_id not in users:
        users.add(user_id)
        with open(USERS_FILE, 'w') as f:
            json.dump(list(users), f)

# --- المهمة المجدولة (آية اليوم) ---
async def send_daily_ayah(context: ContextTypes.DEFAULT_TYPE):
    sura_index = random.randint(1, 114)
    ayah_index = random.randint(1, SURA_AYAH_COUNT[sura_index - 1])
    
    api_url = f"http://api.alquran.cloud/v1/ayah/{sura_index}:{ayah_index}/ar.muyassar"
    
    try:
        response = requests.get(api_url)
        response.raise_for_status()
        data = response.json().get("data")
        
        if data:
            result_text = (
                f"📖 **آية اليوم** 📖\n\n"
                f"_{data['text']}_\n"
                f"({data['surah']['name']} - الآية {data['numberInSurah']})\n\n"
                f"---\n**التفسير الميسر:**\n{data['text']}"
            )
            
            users = load_users()
            for user_id in users:
                try:
                    await context.bot.send_message(chat_id=user_id, text=result_text, parse_mode='Markdown')
                    await asyncio.sleep(0.1) # لتجنب إغراق الـ API
                except Exception as e:
                    logger.error(f"Failed to send daily ayah to {user_id}: {e}")

    except requests.RequestException as e:
        logger.error(f"API Error (Daily Ayah): {e}")

# --- دوال عرض القوائم ---
async def show_main_menu(update: Update, context: ContextTypes.DEFAULT_TYPE, is_edit: bool = False):
    user_id = update.effective_user.id
    save_user(user_id) # حفظ المستخدم عند بدء التشغيل
    
    keyboard = [
        [InlineKeyboardButton("🕋 البحث في القرآن", callback_data='menu_quran')],
        [InlineKeyboardButton("🎧 التلاوات الصوتية", callback_data='menu_audio')],
        [InlineKeyboardButton("📿 حصن المسلم", callback_data='menu_azkar')],
        [InlineKeyboardButton("🕌 مواقيت الصلاة", callback_data='menu_prayer_times')],
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)
    
    text = "اختر أحد الخيارات من القائمة الرئيسية:"
    if is_edit or update.callback_query:
        await update.callback_query.edit_message_text(text, reply_markup=reply_markup)
    else:
        user = update.effective_user
        await update.message.reply_html(
            f"أهلاً بك يا {user.mention_html()} في بوت القرآن الكريم!\n\n{text}",
            reply_markup=reply_markup,
        )

# (بقية دوال عرض القوائم ومعالجات الأزرار والرسائل لم تتغير)
async def show_quran_menu(update: Update, context: ContextTypes.DEFAULT_TYPE):
    keyboard = [
        [InlineKeyboardButton("بحث عن آية", callback_data='quran_search_ayah')],
        [InlineKeyboardButton("تفسير الميسر", callback_data='quran_search_tafsir')],
        [InlineKeyboardButton("➡️ العودة", callback_data='main_menu')]
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)
    await update.callback_query.edit_message_text("اختر نوع البحث:", reply_markup=reply_markup)

async def show_audio_menu(update: Update, context: ContextTypes.DEFAULT_TYPE):
    keyboard = [[InlineKeyboardButton(name, callback_data=f'reader_{identifier}')] for name, identifier in READERS.items()]
    keyboard.append([InlineKeyboardButton("➡️ العودة", callback_data='main_menu')])
    reply_markup = InlineKeyboardMarkup(keyboard)
    await update.callback_query.edit_message_text("اختر القارئ الذي تفضله:", reply_markup=reply_markup)

async def show_azkar_menu(update: Update, context: ContextTypes.DEFAULT_TYPE):
    keyboard = [
        [InlineKeyboardButton("☀️ أذكار الصباح", callback_data='azkar_sabah')],
        [InlineKeyboardButton("🌙 أذكار المساء", callback_data='azkar_masaa')],
        [InlineKeyboardButton("➡️ العودة", callback_data='main_menu')]
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)
    await update.callback_query.edit_message_text("اختر من قائمة الأذكار:", reply_markup=reply_markup)

async def request_location(update: Update, context: ContextTypes.DEFAULT_TYPE):
    keyboard = [[KeyboardButton("📍 مشاركة موقعي الحالي", request_location=True)]]
    reply_markup = ReplyKeyboardMarkup(keyboard, resize_keyboard=True, one_time_keyboard=True)
    await update.callback_query.message.reply_text("للحصول على مواقيت الصلاة، يرجى مشاركة موقعك.", reply_markup=reply_markup)

async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    query = update.callback_query
    await query.answer()
    data = query.data
    if data == 'main_menu': await show_main_menu(update, context, is_edit=True)
    elif data == 'menu_quran': await show_quran_menu(update, context)
    elif data == 'menu_audio': await show_audio_menu(update, context)
    elif data == 'menu_azkar': await show_azkar_menu(update, context)
    elif data == 'menu_prayer_times': await request_location(update, context)
    elif data == 'azkar_sabah': await send_azkar(update, context, 'sabah')
    elif data == 'azkar_masaa': await send_azkar(update, context, 'masaa')
    elif data.startswith('quran_search'):
        search_type = 'tafsir' if 'tafsir' in data else 'ayah'
        context.user_data['state'] = 'awaiting_ayah_ref'
        context.user_data['search_type'] = search_type
        prompt = "تفسيرها" if search_type == 'tafsir' else "للبحث عنها"
        await query.edit_message_text(f"أرسل اسم السورة ورقم الآية لـ{prompt} (مثال: البقرة:255)")
    elif data.startswith('reader_'):
        reader_id = data.split('_', 1)[1]
        context.user_data['reader'] = reader_id
        context.user_data['state'] = 'awaiting_sura_for_audio'
        await query.edit_message_text("تم اختيار القارئ. الآن، اكتب اسم السورة.")

async def handle_text_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    state = context.user_data.get('state')
    if state == 'awaiting_ayah_ref': await perform_text_search(update, context)
    elif state == 'awaiting_sura_for_audio': await perform_audio_search(update, context)
    else: await update.message.reply_text("يرجى استخدام الأزرار للتنقل.", reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("القائمة الرئيسية", callback_data='main_menu')]]))

async def handle_location_message(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    location = update.message.location
    await update.message.reply_text("جاري حساب مواقيت الصلاة...", reply_markup=InlineKeyboardMarkup([[InlineKeyboardButton("القائمة الرئيسية", callback_data='main_menu')]]))
    api_url = f"http://api.aladhan.com/v1/timings/{datetime.now().strftime('%d-%m-%Y')}?latitude={location.latitude}&longitude={location.longitude}&method=5"
    try:
        response = requests.get(api_url)
        response.raise_for_status()
        data = response.json().get("data")
        if not data: await update.message.reply_text("عذراً، لم أتمكن من جلب مواقيت الصلاة.")
        else:
            timings = data['timings']
            prayer_times_text = (f"🕌 **مواقيت الصلاة ليوم {data['date']['readable']}**\n"
                                 f"🗓️ الموافق لـ {data['date']['hijri']['date']}\n\n"
                                 f"**الفجر:** {timings['Fajr']}\n**الشروق:** {timings['Sunrise']}\n"
                                 f"**الظهر:** {timings['Dhuhr']}\n**العصر:** {timings['Asr']}\n"
                                 f"**المغرب:** {timings['Maghrib']}\n**العشاء:** {timings['Isha']}\n")
            await update.message.reply_text(prayer_times_text, parse_mode='Markdown')
    except requests.RequestException as e:
        logger.error(f"API Error (Prayer Times): {e}")
        await update.message.reply_text("حدث خطأ أثناء الاتصال بخدمة مواقيت الصلاة.")

async def send_azkar(update: Update, context: ContextTypes.DEFAULT_TYPE, azkar_type: str):
    # (هذه الدالة لم تتغير)
    pass
async def perform_text_search(update: Update, context: ContextTypes.DEFAULT_TYPE):
    # (هذه الدالة لم تتغير)
    pass
async def perform_audio_search(update: Update, context: ContextTypes.DEFAULT_TYPE):
    # (هذه الدالة لم تتغير)
    pass

# --- دالة التشغيل الرئيسية ---
async def main() -> None:
    application = Application.builder().token("000000").build()
    
    # جدولة المهمة اليومية (تُرسل كل يوم الساعة 7 صباحاً بتوقيت UTC)
    job_queue = application.job_queue
    job_queue.run_daily(send_daily_ayah, time=time(hour=7, minute=0), name="daily_ayah")

    # إضافة المعالجات
    application.add_handler(CommandHandler("start", show_main_menu))
    application.add_handler(CallbackQueryHandler(button_handler))
    application.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text_message))
    application.add_handler(MessageHandler(filters.LOCATION, handle_location_message))

    # تشغيل البوت
    await application.initialize()
    await application.start()
    await application.updater.start_polling()
    
    # إبقاء البرنامج يعمل
    while True:
        await asyncio.sleep(3600)

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Bot stopped by user")

