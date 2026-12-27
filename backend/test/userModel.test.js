const assert = require('node:assert/strict');
const { test } = require('node:test');
const User = require('../model/userModel');

test('saving hashes a new password once and keeps it on profile edits', async t => {
    // Exercise Mongoose validation and save middleware without a running database.
    t.mock.method(User.collection, 'insertOne', async doc => ({ insertedId: doc._id }));
    t.mock.method(User.collection, 'updateOne', async () => ({ matchedCount: 1 }));

    const password = 'test-password';
    const user = new User({ name: 'Test User', email: 'test@example.com', password });
    await user.save();
    const hash = user.password;
    assert.notEqual(hash, password);
    assert.equal(await user.correctPassword(password, hash), true);

    user.name = 'Updated Name';
    await user.save();
    assert.equal(user.password, hash);
});

test('a Google account can be saved without a password', async t => {
    t.mock.method(User.collection, 'insertOne', async doc => ({ insertedId: doc._id }));
    const user = new User({ name: 'Google User', email: 'google@example.com', googleId: 'example-id' });
    await user.save();
    assert.equal(user.password, undefined);
});
