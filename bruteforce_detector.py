#!/usr/bin/env python3
"""
Enhanced Brute-force Detector (PoC)
- False-positive azaltma: recent success kontrolü, whitelist
- Risk skoru (0-100) 
- Opsiyonel: GeoIP ve Threat-Intel API hookları
- Grafikleri matplotlib ile oluşturup screenshots klasörüne kaydeder

"""

import os
import pandas as pd
from datetime import datetime, timedelta
from tabulate import tabulate
import matplotlib.pyplot as plt
import requests

# ---------- AYARLAR / CONFIG ----------

LOGFILE = "auth.log" # Analiz edilecek log dosyası
REPORT = "bruteforce_report.csv" # Çıktı CSV dosyası
TIME_WINDOW_MIN = 5    # 5 dakikalık pencere
FAIL_THRESHOLD = 3     # şüpheli saymak için 3 FAIL yeterli


# Güvenilir IP ve kullanıcılar (whitelist)
WHITELIST_IPS = {"127.0.0.1", "192.168.1.1"}
WHITELIST_USERS = {"service-account"}



# Grafiklerin kaydedileceği klasör
os.makedirs("screenshots", exist_ok=True)

# ---------- LOG DOSYASINI OKUMA ----------
def load_log(path):
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) >= 4:
                try:
                    ts = datetime.strptime(parts[0] + " " + parts[1], "%Y-%m-%d %H:%M:%S")
                except:
                    continue
                rows.append({"ts": ts, "user": parts[2], "result": parts[3], "ip": parts[4] if len(parts)>=5 else ""})
    return pd.DataFrame(rows)



# ---------- FALSE-POSITIVE HELPERS ----------
def had_recent_success(df, user, within_minutes=5):
    if df.empty:
        return False
    cutoff = df['ts'].max() - timedelta(minutes=within_minutes)
    return any(df[(df['user']==user) & (df['ts']>=cutoff)]['result']=="SUCCESS")

def unique_users_from_ip(df, ip, within_minutes=5):
    if df.empty:
        return 0
    cutoff = df['ts'].max() - timedelta(minutes=within_minutes)
    return df[(df['ip']==ip) & (df['ts']>=cutoff)]['user'].nunique()

# ---------- RISK SCORE ----------


def compute_risk_score(df, target_type, key, fail_count, first_seen, last_seen):
    score = min(50, fail_count*2)
    if target_type=="ip":
        score += unique_users_from_ip(df,key,TIME_WINDOW_MIN)*10
    if first_seen and (first_seen.hour<6 or first_seen.hour>22):
        score += 10
    duration = (last_seen-first_seen).total_seconds() if first_seen and last_seen else 0
    if duration<=60 and fail_count>=5:
        score += 10
    if target_type=="user" and had_recent_success(df,key,5):
        score = max(0,score-20)
    score = max(0,min(100,score))
    if score>=80: return score,"KRITIK"
    elif score>=50: return score,"YUKSEK"
    elif score>=20: return score,"ORTA"
    else: return score,"DUSUK"


# ---------- ALERTS ----------
def aggregate_alerts(df):
    if df.empty: 
        return pd.DataFrame(columns=["type","key","first_seen","last_seen","max_fail_count","notes","risk_score","risk_label"])
    
    fails = df[df["result"]=="FAIL"].copy().sort_values("ts")
    fails = fails[~fails["ip"].isin(WHITELIST_IPS)]
    fails = fails[~fails["user"].isin(WHITELIST_USERS)]
    alerts = []

    # User bazlı
    for user, group in fails.groupby("user"):
        times = group["ts"].tolist()
        max_count, first_seen, last_seen = 0,None,None
        for i in range(len(times)):
            window_end = times[i]+timedelta(minutes=TIME_WINDOW_MIN)
            j=i
            while j<len(times) and times[j]<=window_end:
                j+=1
            if j-i>max_count:
                max_count = j-i
                first_seen = times[i]
                last_seen = times[j-1] if j-1<len(times) else times[-1]
        if max_count>=FAIL_THRESHOLD:
            score,label = compute_risk_score(df,"user",user,max_count,first_seen,last_seen)
            alerts.append({"type":"user","key":user,"first_seen":first_seen,"last_seen":last_seen,
                           "max_fail_count":max_count,"notes":f"{max_count} FAILs","risk_score":score,"risk_label":label})

    # IP bazlı
    for ip, group in fails.groupby("ip"):
        if not ip: continue
        times = group["ts"].tolist()
        max_count, first_seen, last_seen = 0,None,None
        for i in range(len(times)):
            window_end = times[i]+timedelta(minutes=TIME_WINDOW_MIN)
            j=i
            while j<len(times) and times[j]<=window_end:
                j+=1
            if j-i>max_count:
                max_count = j-i
                first_seen = times[i]
                last_seen = times[j-1] if j-1<len(times) else times[-1]
        if max_count>=FAIL_THRESHOLD:
            score,label = compute_risk_score(df,"ip",ip,max_count,first_seen,last_seen)
            alerts.append({"type":"ip","key":ip,"first_seen":first_seen,"last_seen":last_seen,
                           "max_fail_count":max_count,"notes":f"{max_count} FAILs","risk_score":score,"risk_label":label})
    out = pd.DataFrame(alerts)
    if not out.empty:
        out["first_seen"] = out["first_seen"].dt.strftime("%Y-%m-%d %H:%M:%S")
        out["last_seen"] = out["last_seen"].dt.strftime("%Y-%m-%d %H:%M:%S")
    return out.sort_values("risk_score",ascending=False)

# ---------- GRAFIKLER ----------
def plot_failures_by_hour(df):
    if df.empty: return
    df['hour'] = df['ts'].dt.hour
    fails = df[df['result']=="FAIL"]
    by_hour = fails.groupby('hour').size()
    if by_hour.empty: return
    by_hour.plot(kind='bar', figsize=(8,4), title="Failed login attempts by hour")
    plt.savefig("screenshots/fails_by_hour.png")
    plt.close()

def plot_top_targets(df, top_n=10):
    if df.empty: return
    fails = df[df['result']=="FAIL"]
    top = fails.groupby('user').size().sort_values(ascending=False).head(top_n)
    if top.empty: return
    top.plot(kind='barh', figsize=(8,5), title="Top targeted users")
    plt.savefig("screenshots/top_targets.png")
    plt.close()

# ---------- MAIN ----------
def main():
    print("=== Brute-force Detector ===")
    df = load_log(LOGFILE)
    if df.empty:
        print("No data to process."); return

    alerts = aggregate_alerts(df)
    if alerts.empty:
        print("🎉 No suspicious activity found.")
    else:
        print(tabulate(alerts, headers="keys", tablefmt="grid", showindex=False))
        alerts.to_csv(REPORT, index=False, encoding="utf-8-sig")
        print(f"CSV saved: {REPORT}")

    plot_failures_by_hour(df)
    plot_top_targets(df)
    print("Plots saved to screenshots/")

if __name__=="__main__":
    main()



    