import expect from 'expect.js';
import { Keychain } from '../public/password-manager.js';

function expectReject(promise) {
    return promise.then(
        (result) => expect().fail(`Expected failure, but function returned ${result}`),
        (error) => {},
    );
}

describe('Password manager', async function() {
    this.timeout(20000);
    let password = "password123!";

    let kvs = {
        "service1": "value1",
        "service2": "value2",
        "service3": "value3"
    };

    describe('functionality', async function() {

        it('inits without an error', async function() {
            await Keychain.init(password);
        });

        it('can set and retrieve a password', async function() {
            let keychain = await Keychain.init(password);
            let url = 'www.stanford.edu';
            let pw = 'sunetpassword';
            await keychain.set(url, pw);
            expect(await keychain.get(url)).to.equal(pw);
        });

        it('can set and retrieve multiple passwords', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            for (let k in kvs) {
                expect(await keychain.get(k)).to.equal(kvs[k]);
            }
        });

        it('returns null for non-existent passwords', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            expect(await keychain.get('www.stanford.edu')).to.be(null);
        });

        it('can remove a password', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            expect(await keychain.remove('service1')).to.be(true);
            expect(await keychain.get('service1')).to.be(null);
        });

        it('returns false if there is no password for the domain being removed', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            expect(await keychain.remove('www.stanford.edu')).to.be(false);
        });

        it('can dump and restore the database', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            let data = await keychain.dump();
            let contents = data[0];
            let checksum = data[1];
            let newKeychain = await Keychain.load(password, contents, checksum);

            // Make sure it's valid JSON
            expect(async function() {
                JSON.parse(contents)
            }).not.to.throwException();
            for (let k in kvs) {
                expect(await newKeychain.get(k)).to.equal(kvs[k]);
            }
        });

        it('fails to restore the database if checksum is wrong', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            let data = await keychain.dump();
            let contents = data[0];
            let fakeChecksum = '3GB6WSm+j+jl8pm4Vo9b9CkO2tZJzChu34VeitrwxXM=';
            await expectReject(Keychain.load(password, contents, fakeChecksum));
        });

        it('returns false if trying to load with an incorrect password', async function() {
            let keychain = await Keychain.init(password);
            for (let k in kvs) {
                await keychain.set(k, kvs[k]);
            }
            let data = await keychain.dump();
            let contents = data[0];
            let checksum = data[1];
            await expectReject(Keychain.load("fakepassword", contents, checksum));
        });
    });

    describe('security', async function() {

        // Very basic test to make sure you're not doing the most naive thing
        it("doesn't store domain names and passwords in the clear", async function() {
            let keychain = await Keychain.init(password);
            let url = 'www.stanford.edu';
            let pw = 'sunetpassword';
            await keychain.set(url, pw);
            let data = await keychain.dump();
            let contents = data[0];
            expect(contents).not.to.contain(password);
            expect(contents).not.to.contain(url);
            expect(contents).not.to.contain(pw);
        });

        // This test won't be graded directly -- it just exists to make sure your
        // dump include a kvs object with all your urls and passwords, because
        // we will be using that in other tests.
        it('includes a kvs object in the serialized dump', async function() {
            let keychain = await Keychain.init(password);
            for (let i = 0; i < 10; i++) {
                await keychain.set(String(i), String(i));
            }
            let data = await keychain.dump();
            let contents = data[0];
            let contentsObj = JSON.parse(contents);
            expect(contentsObj).to.have.key('kvs');
            expect(contentsObj.kvs).to.be.an('object');
            expect(Object.getOwnPropertyNames(contentsObj.kvs)).to.have.length(10);
        });

        // Regression tests: attacks 1 and 2 worked against version 1.
        // docs/HOW-IT-WORKS.md explains each one.

        it('detects ciphertexts swapped between two entries', async function() {
            let keychain = await Keychain.init(password);
            await keychain.set('bank.com', 'bank secret');
            await keychain.set('evil.com', 'evil password');
            let [contents] = await keychain.dump();
            let vault = JSON.parse(contents);
            let [a, b] = Object.keys(vault.kvs);
            [vault.kvs[a], vault.kvs[b]] = [vault.kvs[b], vault.kvs[a]];
            await expectReject(Keychain.load(password, JSON.stringify(vault)));

            // Second layer: even without the file's MAC, decryption refuses.
            keychain.kvs = vault.kvs;
            await expectReject(keychain.get('evil.com'));
        });

        it('rejects a vault whose checksum was stripped', async function() {
            let keychain = await Keychain.init(password);
            let vault = JSON.parse((await keychain.dump())[0]);
            delete vault.checksum;
            await expectReject(Keychain.load('wrong password', JSON.stringify(vault)));
            await expectReject(Keychain.load(password, JSON.stringify(vault)));
        });

        it('detects a change to any field, and a deleted entry', async function() {
            let keychain = await Keychain.init(password);
            await keychain.set('a.com', 'secret');
            let [contents] = await keychain.dump();
            let id = Object.keys(keychain.kvs)[0];
            let other = Buffer.alloc(16).toString('base64');
            let edits = [
                (v) => { v.version = 1; },
                (v) => { v.salt = other; },
                (v) => { v.iterations += 1; },
                (v) => { v.kvs[id].iv = other; },
                (v) => { v.kvs[id].ciphertext = other; },
                (v) => { delete v.kvs[id]; }
            ];
            for (let edit of edits) {
                let vault = JSON.parse(contents);
                edit(vault);
                await expectReject(Keychain.load(password, JSON.stringify(vault)));
            }
        });

        it('refuses weak or absurd key derivation settings', async function() {
            let vault = JSON.parse((await (await Keychain.init(password)).dump())[0]);
            for (let iterations of [1, 1e12, '600000', null]) {
                await expectReject(Keychain.load(password, JSON.stringify({ ...vault, iterations })));
            }
        });

        it('detects a rollback when the caller kept the latest checksum', async function() {
            let keychain = await Keychain.init(password);
            let [oldContents] = await keychain.dump();
            await keychain.set('a.com', 'secret');
            let [, checksum] = await keychain.dump();
            await expectReject(Keychain.load(password, oldContents, checksum));
        });

        it('hides password length', async function() {
            let keychain = await Keychain.init(password);
            await keychain.set('a.com', 'x');
            await keychain.set('b.com', 'x'.repeat(60));
            let [a, b] = Object.values(keychain.kvs);
            expect(a.ciphertext.length).to.equal(b.ciphertext.length);
        });

        it('uses a new salt per vault and a new IV per write', async function() {
            let one = await Keychain.init(password);
            let two = await Keychain.init(password);
            expect(one.salt).not.to.eql(two.salt);
            await one.set('a.com', 'secret');
            let first = Object.values(one.kvs)[0];
            await one.set('a.com', 'secret');
            expect(Object.values(one.kvs)[0].iv).not.to.equal(first.iv);
        });

        it('round-trips long, empty and non-English values', async function() {
            let keychain = await Keychain.init(password);
            for (let value of ['', 'كلمة السر 🔑', 'x'.repeat(5000), 'trailing\0']) {
                await keychain.set('site', value);
                expect(await keychain.get('site')).to.equal(value);
                expect(await keychain.entries()).to.eql([{ name: 'site', value }]);
            }
        });
    });
});
