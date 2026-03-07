const request = require('supertest');
const mongoose = require('mongoose');
const app = require('../src/app');
const User = require('../src/models/User');

const BASE_URL = '/api/v1/auth';

const testUser = {
  name: 'Test User',
  email: 'test@example.com',
  password: 'Test@1234',
};

beforeAll(async () => {
  await mongoose.connect(process.env.MONGO_URI || 'mongodb://localhost:27017/auth_test');
});

afterAll(async () => {
  await User.deleteMany({});
  await mongoose.connection.close();
});

afterEach(async () => {
  await User.deleteMany({});
});

describe('POST /register', () => {
  it('should register a new user', async () => {
    const res = await request(app).post(`${BASE_URL}/register`).send(testUser);
    expect(res.status).toBe(201);
    expect(res.body.success).toBe(true);
    expect(res.body.data.accessToken).toBeDefined();
    expect(res.body.data.user.password).toBeUndefined();
  });

  it('should reject duplicate email', async () => {
    await request(app).post(`${BASE_URL}/register`).send(testUser);
    const res = await request(app).post(`${BASE_URL}/register`).send(testUser);
    expect(res.status).toBe(409);
  });

  it('should reject weak password', async () => {
    const res = await request(app)
      .post(`${BASE_URL}/register`)
      .send({ ...testUser, password: 'weak' });
    expect(res.status).toBe(422);
  });
});

describe('POST /login', () => {
  beforeEach(async () => {
    await request(app).post(`${BASE_URL}/register`).send(testUser);
  });

  it('should login with valid credentials', async () => {
    const res = await request(app)
      .post(`${BASE_URL}/login`)
      .send({ email: testUser.email, password: testUser.password });
    expect(res.status).toBe(200);
    expect(res.body.data.accessToken).toBeDefined();
  });

  it('should reject invalid password', async () => {
    const res = await request(app)
      .post(`${BASE_URL}/login`)
      .send({ email: testUser.email, password: 'Wrong@1234' });
    expect(res.status).toBe(401);
  });
});

describe('GET /me', () => {
  it('should return current user with valid token', async () => {
    const reg = await request(app).post(`${BASE_URL}/register`).send(testUser);
    const token = reg.body.data.accessToken;

    const res = await request(app)
      .get(`${BASE_URL}/me`)
      .set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(res.body.data.user.email).toBe(testUser.email);
  });

  it('should reject request without token', async () => {
    const res = await request(app).get(`${BASE_URL}/me`);
    expect(res.status).toBe(401);
  });
});