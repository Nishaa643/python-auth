import smtplib
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import os

def send_email(to: str, subject: str, html: str):
    gmail_user = os.getenv('EMAIL_USER')
    gmail_pass = os.getenv('EMAIL_PASS')

    msg = MIMEMultipart('alternative')
    msg['Subject'] = subject
    msg['From'] = f'Auth App <{gmail_user}>'
    msg['To'] = to

    msg.attach(MIMEText(html, 'html'))

    with smtplib.SMTP_SSL('smtp.gmail.com', 465) as smtp:
        smtp.login(gmail_user, gmail_pass)
        smtp.sendmail(gmail_user, to, msg.as_string())
        print(f'Email sent to {to}')