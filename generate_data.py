import csv
import datetime
import hashlib
import os
import random

DATA_DIR = "data"
STAFF_FILE = os.path.join(DATA_DIR, "staff.csv")
PATIENTS_FILE = os.path.join(DATA_DIR, "patients.csv")
BREACHED_FILE = os.path.join(DATA_DIR, "breached_emails.csv")
LOGINS_TXT = os.path.join(DATA_DIR, "demo_staff_logins.txt")

FIRST_NAMES_M = [
    "Aarav", "Rohan", "Vikram", "Arjun", "Karthik", "Siddharth", "Rahul", "Aditya",
    "Nikhil", "Pranav", "Suresh", "Manoj", "Deepak", "Rajesh", "Anil", "Sanjay",
    "Varun", "Kiran", "Harsh", "Dev", "Vivek", "Gaurav", "Nitin", "Akash", "Sameer"
]
FIRST_NAMES_F = [
    "Ananya", "Meera", "Priya", "Kavya", "Divya", "Sneha", "Pooja", "Neha",
    "Riya", "Shreya", "Aishwarya", "Lakshmi", "Deepika", "Swati", "Nandini",
    "Bhavna", "Rekha", "Geeta", "Sunita", "Aditi", "Tanvi", "Sonal", "Isha", "Nisha", "Mira"
]
LAST_NAMES = [
    "Sharma", "Nair", "Verma", "Rao", "Patel", "Reddy", "Iyer", "Menon", "Kumar",
    "Gupta", "Joshi", "Kulkarni", "Deshmukh", "Bhat", "Hegde", "Shetty", "Pillai",
    "Singh", "Chauhan", "Mehta", "Malhotra", "Kapoor", "Bose", "Sen", "Das",
    "Mishra", "Pandey", "Tiwari", "Banerjee", "Chatterjee"
]
DEPARTMENTS = [
    "Cardiology", "Neurology", "Orthopedics", "Pediatrics", "General Medicine",
    "Emergency", "Oncology", "Surgery", "Radiology", "Pharmacy", "Pathology"
]
WARDS = [
    ("Cardiology ICU", "ICU"),
    ("General Ward A", "GW"),
    ("General Ward B", "GW"),
    ("Surgery Ward", "SW"),
    ("Pediatrics Ward", "PD"),
    ("Emergency Care", "ER"),
    ("Oncology Wing", "ON"),
    ("Orthopedics Unit", "OR"),
    ("Outpatient Clinic", "OP"),
]
BLOOD_GROUPS = ["A+", "A-", "B+", "B-", "O+", "O-", "AB+", "AB-"]
CITIES = [
    "Bengaluru", "Mysuru", "Hubballi", "Mangaluru", "Chennai", "Hyderabad",
    "Mumbai", "Pune", "Kochi", "Delhi", "Jaipur", "Ahmedabad"
]
STREETS = [
    "MG Road", "Indiranagar 12th Main", "Jayanagar 4th Block", "Park Avenue",
    "Lake View Street", "Station Road", "Ring Road", "Gandhi Nagar"
]
DIAGNOSES = [
    ("Type 2 Diabetes", "Moderate", "Metformin 500mg BD", "HbA1c: 7.8% | Fasting Glucose: 156 mg/dL"),
    ("Hypertension", "Moderate", "Amlodipine 5mg OD", "Lipid Panel: Borderline High | ECG: Normal"),
    ("Acute Appendicitis", "Critical", "IV Ceftriaxone, Analgesics", "WBC: 14,800 /uL | Ultrasound: Positive"),
    ("Seasonal Asthma", "Stable", "Salbutamol Inhaler PRN", "Spirometry FEV1: 82% | IgE: Elevated"),
    ("Coronary Artery Disease", "Critical", "Aspirin 75mg, Atorvastatin 40mg", "Troponin I: Elevated | Echo EF: 48%"),
    ("Migraine Disorder", "Stable", "Sumatriptan 50mg PRN", "MRI Brain: Unremarkable | CBC: Normal"),
    ("Osteoarthritis (Knee)", "Stable", "Paracetamol 650mg, Physiotherapy", "X-Ray: Joint Space Narrowing"),
    ("Dengue Fever", "Critical", "IV Fluids, Paracetamol", "Platelets: 68,000 /uL | NS1: Positive"),
    ("Chronic Kidney Disease (Stage 2)", "Moderate", "Telmisartan 40mg, Diet Control", "Creatinine: 1.5 mg/dL | eGFR: 64"),
    ("Major Depressive Disorder [Sensitive]", "Moderate", "Sertraline 50mg OD", "Psych Eval: Follow-up in 2 weeks"),
    ("HIV Positive - On ART [Highly Sensitive]", "Stable", "TLD Regimen OD", "CD4 Count: 610 | Viral Load: Undetectable"),
    ("Pneumonia", "Critical", "Azithromycin 500mg, Oxygen Therapy", "Chest X-Ray: Right Lower Lobe Opacity"),
    ("Hypothyroidism", "Stable", "Levothyroxine 50mcg OD", "TSH: 6.4 uIU/mL | Free T4: Normal"),
    ("Gastroenteritis", "Outpatient", "ORS, Ondansetron 4mg", "Electrolytes: Mildly Low K+"),
    ("Early Stage Breast Carcinoma [Sensitive]", "Critical", "Oncology Regimen Cycle 2", "Biopsy: Positive | CT: Localized"),
]
ALLERGIES = ["None known", "Penicillin", "Sulfa drugs", "Aspirin", "Latex", "Peanuts", "Iodine contrast"]
PAYMENT_STATUSES = ["Paid", "Pending", "Insurance Claim", "Partially Paid"]
BREACH_SOURCES = [
    "2025_HealthPortal_Leak",
    "ThirdParty_Vendor_Dump",
    "Phishing_Campaign_2025",
    "DarkWeb_ComboList_Mock",
    "Legacy_Payroll_Leak",
]
AVATAR_COLORS = [
    "#0284c7", "#0d9488", "#7c3aed", "#db2777", "#ea580c",
    "#2563eb", "#059669", "#4f46e5", "#0891b2", "#be123c"
]
WEAK_PASSWORDS = ["Hospital123", "Pass@2024", "Welcome123", "Nurse2025", "Clinic@123"]


def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode("utf-8")).hexdigest()


def generate_all():
    os.makedirs(DATA_DIR, exist_ok=True)
    rng = random.Random(42)

    staff_rows = []
    used_emails = set()

    seed_accounts = [
        ("S001", "Dr. Sharma", "dr.sharma@hospital.org", "Doctor", "Cardiology", "Doctor@123"),
        ("S002", "Nurse Priya", "nurse.priya@hospital.org", "Nurse", "General Ward", "Nurse@123"),
        ("S003", "System Admin", "admin@hospital.org", "Admin", "IT Security", "Admin@123"),
    ]
    for sid, name, email, role, dept, pwd in seed_accounts:
        used_emails.add(email)
        staff_rows.append({
            "staff_id": sid,
            "name": name,
            "email": email,
            "role": role,
            "department": dept,
            "password_hash": hash_password(pwd),
            "plain_demo_password": pwd,
        })

    role_plan = (
        ["Doctor"] * 34 +
        ["Nurse"] * 29 +
        ["Lab Technician"] * 10 +
        ["Receptionist"] * 10 +
        ["Pharmacist"] * 8 +
        ["Billing"] * 4 +
        ["Admin"] * 2
    )
    rng.shuffle(role_plan)

    for idx, role in enumerate(role_plan, start=4):
        sid = f"S{idx:03d}"
        is_female = rng.random() < 0.5
        fname = rng.choice(FIRST_NAMES_F if is_female else FIRST_NAMES_M)
        lname = rng.choice(LAST_NAMES)
        prefix = "Dr. " if role == "Doctor" else ("Nurse " if role == "Nurse" else "")
        full_name = f"{prefix}{fname} {lname}"

        base_email = f"{fname.lower()}.{lname.lower()}@hospital.org"
        email = base_email
        counter = 2
        while email in used_emails:
            email = f"{fname.lower()}.{lname.lower()}{counter}@hospital.org"
            counter += 1
        used_emails.add(email)

        if role == "Admin":
            dept = "IT Security"
        elif role == "Billing":
            dept = "Billing & Accounts"
        elif role == "Receptionist":
            dept = "Front Desk"
        elif role == "Pharmacist":
            dept = "Pharmacy"
        elif role == "Lab Technician":
            dept = "Pathology"
        else:
            dept = rng.choice(DEPARTMENTS)

        role_tag = role.replace(" ", "")[:3].capitalize()
        pwd = f"{role_tag}@{rng.randint(1000, 9999)}"

        staff_rows.append({
            "staff_id": sid,
            "name": full_name,
            "email": email,
            "role": role,
            "department": dept,
            "password_hash": hash_password(pwd),
            "plain_demo_password": pwd,
        })

    breached_rows = [{
        "email": "nurse.priya@hospital.org",
        "breach_source": "2025_HealthPortal_Leak",
        "exposed_field": "email,password",
        "risk_level": "HIGH",
    }]
    candidate_staff = [s for s in staff_rows if s["email"] not in (
        "dr.sharma@hospital.org", "admin@hospital.org", "nurse.priya@hospital.org"
    )]
    leaked_sample = rng.sample(candidate_staff, 11)
    for s in leaked_sample:
        weak_pwd = rng.choice(WEAK_PASSWORDS)
        s["plain_demo_password"] = weak_pwd
        s["password_hash"] = hash_password(weak_pwd)
        breached_rows.append({
            "email": s["email"],
            "breach_source": rng.choice(BREACH_SOURCES),
            "exposed_field": "email,password",
            "risk_level": rng.choice(["HIGH", "CRITICAL"]),
        })

    with open(STAFF_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f, fieldnames=["staff_id", "name", "email", "role", "department", "password_hash"]
        )
        writer.writeheader()
        for s in staff_rows:
            writer.writerow({k: s[k] for k in writer.fieldnames})

    breached_set = {b["email"] for b in breached_rows}
    with open(LOGINS_TXT, "w", encoding="utf-8") as f:
        f.write("=== MEDSHIELD SYNTHETIC DEMO STAFF CREDENTIALS (100 ACCOUNTS) ===\n")
        f.write("ID   | ROLE           | BREACHED? | EMAIL                              | PASSWORD\n")
        f.write("-" * 92 + "\n")
        for s in staff_rows:
            flag = "YES" if s["email"] in breached_set else "NO "
            f.write(
                f"{s['staff_id']} | {s['role']:<14} | {flag:<9} | {s['email']:<34} | {s['plain_demo_password']}\n"
            )

    with open(BREACHED_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["email", "breach_source", "exposed_field", "risk_level"])
        writer.writeheader()
        writer.writerows(breached_rows)

    doctors = [s["name"] for s in staff_rows if s["role"] == "Doctor"]
    start_date = datetime.date(2025, 1, 1)

    patient_fields = [
        "patient_id", "name", "age", "gender", "blood_group", "phone", "email",
        "address", "emergency_contact", "admission_date", "ward", "room_no",
        "attending_doctor", "diagnosis", "severity", "allergies", "medications",
        "vitals", "lab_summary", "insurance_id", "national_id_masked",
        "doctor_notes", "billing_amount", "payment_status", "avatar_color"
    ]

    with open(PATIENTS_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=patient_fields)
        writer.writeheader()

        for i in range(1, 1001):
            gender = rng.choice(["Male", "Female"])
            fname = rng.choice(FIRST_NAMES_M if gender == "Male" else FIRST_NAMES_F)
            lname = rng.choice(LAST_NAMES)
            full_name = f"{fname} {lname}"
            age = rng.randint(4, 86)
            ward, code = rng.choice(WARDS)
            room = f"{code}-{rng.randint(101, 499)}"
            diag, sev, meds, labs = rng.choice(DIAGNOSES)
            adm_date = (start_date + datetime.timedelta(days=rng.randint(0, 700))).isoformat()
            emg_name = f"{rng.choice(FIRST_NAMES_M + FIRST_NAMES_F)} {lname}"
            sys_bp = rng.randint(102, 158)
            dia_bp = rng.randint(64, 98)
            hr = rng.randint(62, 114)
            spo2 = rng.randint(92, 100)
            temp = round(rng.uniform(97.6, 102.4), 1)
            bill = rng.randint(25, 650) * 500

            writer.writerow({
                "patient_id": f"P{i:04d}",
                "name": full_name,
                "age": age,
                "gender": gender,
                "blood_group": rng.choice(BLOOD_GROUPS),
                "phone": f"+91-90000-{rng.randint(10000, 99999)}",
                "email": f"patient.{i:04d}@demo.invalid",
                "address": f"#{rng.randint(10, 420)}, {rng.choice(STREETS)}, {rng.choice(CITIES)}",
                "emergency_contact": f"{emg_name} (+91-90001-{rng.randint(10000, 99999)})",
                "admission_date": adm_date,
                "ward": ward,
                "room_no": room,
                "attending_doctor": rng.choice(doctors),
                "diagnosis": diag,
                "severity": sev,
                "allergies": rng.choice(ALLERGIES),
                "medications": meds,
                "vitals": f"BP {sys_bp}/{dia_bp} mmHg | HR {hr} bpm | SpO2 {spo2}% | Temp {temp} F",
                "lab_summary": labs,
                "insurance_id": f"HLTH-DEMO-{rng.randint(100000, 999999)}",
                "national_id_masked": f"XXXX-XXXX-{rng.randint(1000, 9999)}",
                "doctor_notes": (
                    f"Patient admitted under {ward}. Monitoring response to {meds.split(',')[0]}. "
                    f"Review vitals every 6 hours and re-check lab panel before discharge."
                ),
                "billing_amount": f"INR {bill:,}",
                "payment_status": rng.choice(PAYMENT_STATUSES),
                "avatar_color": rng.choice(AVATAR_COLORS),
            })

    print(f"[OK] Generated {len(staff_rows)} staff/doctors -> {STAFF_FILE}")
    print(f"[OK] Generated {len(breached_rows)} breached credential alerts -> {BREACHED_FILE}")
    print(f"[OK] Generated 1000 patient records -> {PATIENTS_FILE}")
    print(f"[OK] Saved login cheat sheet -> {LOGINS_TXT}")


if __name__ == "__main__":
    generate_all()

