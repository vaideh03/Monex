from werkzeug.security import generate_password_hash, check_password_hash
from core.database import mongo

def add_user(username, password, full_name=None, organization=None, role=None, access_level=None, email=None):
    existing_user = mongo.db.users.find_one({"username": username})
    if existing_user:
        return False, "User already exists."
    
    new_user = {
        "username": username,
        "password": generate_password_hash(password),
        "full_name": full_name,
        "organization": organization,
        "role": role,
        "access_level": access_level,
        "email": email or ""
    }
    try:
        mongo.db.users.insert_one(new_user)
        return True, "User registered successfully."
    except Exception as e:
        return False, f"Database error: {str(e)}"

def verify_user(username, password):
    user = mongo.db.users.find_one({"username": username})
    if user and check_password_hash(user["password"], password):
        return True, {
            "username": user.get("username"),
            "full_name": user.get("full_name"),
            "organization": user.get("organization"),
            "role": user.get("role"),
            "access_level": user.get("access_level"),
            "email": user.get("email")
        }
    return False, None
