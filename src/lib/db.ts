import { MongoClient, Db, Collection, ObjectId } from 'mongodb';
import { hashContactIdentifier } from './crypto.js';

export interface UserDocument {
  _id: ObjectId;
  email: string;
  email_hash?: string;
  passwordHash: string;
  emailVerified: boolean;
  status: 'active' | 'disabled';
  zenuxsUserId?: string | null;
  createdAt: Date;
  updatedAt: Date;
  lastLoginAt: Date | null;
}

export interface SessionDocument {
  _id: ObjectId;
  userId: ObjectId;
  familyId: ObjectId;
  refreshTokenHash: string;
  userAgent: string | null;
  ip: string | null;
  expiresAt: Date;
  createdAt: Date;
  lastActiveAt?: Date | null;
  revokedAt: Date | null;
}

export class Database {
  private client: MongoClient;
  private db: Db | null = null;
  private readonly dbName = 'nebron_auth';

  constructor(mongoUrl: string) {
    this.client = new MongoClient(mongoUrl);
  }

  async connect(): Promise<Db> {
    if (!this.db) {
      await this.client.connect();
      this.db = this.client.db(this.dbName);
      await this.initIndexes();
    }
    return this.db;
  }

  getDb(): Db {
    if (!this.db) {
      throw new Error('Database not connected. Call connect() first.');
    }
    return this.db;
  }

  get users(): Collection<UserDocument> {
    return this.getDb().collection<UserDocument>('users');
  }

  get sessions(): Collection<SessionDocument> {
    return this.getDb().collection<SessionDocument>('sessions');
  }

  async initIndexes(): Promise<void> {
    const db = this.getDb();
    const users = db.collection<UserDocument>('users');
    const sessions = db.collection<SessionDocument>('sessions');

    await users.createIndex({ email: 1 }, { unique: true });
    await users.createIndex({ email_hash: 1 }, { sparse: true });
    try {
      await users.dropIndex('zenuxsUserId_1');
    } catch {
      // Ignore if index does not exist or has different options
    }
    await users.createIndex(
      { zenuxsUserId: 1 },
      { unique: true, partialFilterExpression: { zenuxsUserId: { $type: 'string' } } }
    );
    await sessions.createIndex({ refreshTokenHash: 1 }, { unique: true });
    await sessions.createIndex({ expiresAt: 1 }, { expireAfterSeconds: 0 });
    await sessions.createIndex({ userId: 1 });
    await sessions.createIndex({ familyId: 1 });
  }

  async backfillEmailHashes(salt: string): Promise<number> {
    const users = this.users;
    const cursor = users.find(
      { $or: [{ email_hash: { $exists: false } }, { email_hash: '' }] },
      { projection: { _id: 1, email: 1 } }
    );
    let updatedCount = 0;
    const ops: Array<{ updateOne: { filter: { _id: ObjectId }; update: { $set: { email_hash: string } } } }> = [];
    for await (const doc of cursor) {
      if (!doc.email) continue;
      ops.push({
        updateOne: {
          filter: { _id: doc._id },
          update: { $set: { email_hash: hashContactIdentifier(doc.email, salt) } },
        },
      });
      if (ops.length >= 500) {
        const res = await users.bulkWrite(ops, { ordered: false });
        updatedCount += res.modifiedCount;
        ops.length = 0;
      }
    }
    if (ops.length > 0) {
      const res = await users.bulkWrite(ops, { ordered: false });
      updatedCount += res.modifiedCount;
    }
    return updatedCount;
  }

  async ping(): Promise<boolean> {
    try {
      if (!this.db) return false;
      const res = await this.db.command({ ping: 1 });
      return res.ok === 1;
    } catch {
      return false;
    }
  }

  async disconnect(): Promise<void> {
    if (this.client) {
      await this.client.close();
      this.db = null;
    }
  }
}
