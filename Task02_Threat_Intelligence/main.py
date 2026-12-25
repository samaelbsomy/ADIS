from threat_intelligence.database import Database

def main():

    db = Database()

    db.initialize()

    print("Database initialized successfully!")

    print(f"\nDatabase path: {db.db_path}")

    print("\n=== DATABASE TABLES ===\n")

    for table in db.get_tables():

        print(f"- {table}")


if __name__ == "__main__":
    main()
