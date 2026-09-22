from getpass import getpass
from credentials.signup import sign_up

LINE = "=" * 65
def banner(title):
    print("\n" + LINE)
    print(title.center(65))
    print(LINE)


def signup_menu(users):
    banner("1. CREATE ACCOUNT")
    username = input("Username: ")
    password = getpass("Password: ")
    success, message = sign_up(username, password, users)
    print("\n" + "-" * 65)
    print(message)
    print("-" * 65)

    return success

def main():
    users = {}
    while True:
        banner("SECUREVAULT CLIENT")

        print("  1) Create Account")
        print("  2) Login")
        print("-" * 65)
        print("  0) Exit")
        print(LINE)

        choice = input("Enter your choice: ").strip()
        if choice == "1":
            signup_menu(users)

        elif choice == "2":
            banner("2. LOGIN")
            print("Login will be added later.")

        elif choice == "0":
            print("Goodbye.")
            break
        else:
            print("Invalid choice. Please try again.")