import expect from 'expect.js';
import { breachCount } from '../public/breach.js';

// SHA-1("password") = 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8
const SUFFIX = '1E4C9B93F3F0682250B6CF8331B7EE68FD8';

function fakeApi(body, status = 200) {
    const calls = [];
    const fetchFn = async (url, options) => {
        calls.push({ url, options });
        return new Response(body, { status });
    };
    return { calls, fetchFn };
}

describe('Breach check', function() {
    it('sends only the first 5 characters of the hash', async function() {
        const { calls, fetchFn } = fakeApi('');
        await breachCount('password', fetchFn);
        expect(calls).to.have.length(1);
        expect(calls[0].url).to.equal('https://api.pwnedpasswords.com/range/5BAA6');
        expect(JSON.stringify(calls)).not.to.contain(SUFFIX);
    });

    it('returns the count for a match', async function() {
        const { fetchFn } = fakeApi(`${'0'.repeat(35)}:3\r\n${SUFFIX}:42\r\n`);
        expect(await breachCount('password', fetchFn)).to.equal(42);
    });

    it('treats padding rows and missing hashes as not found', async function() {
        expect(await breachCount('password', fakeApi(`${SUFFIX}:0`).fetchFn)).to.equal(0);
        expect(await breachCount('password', fakeApi(`${'0'.repeat(35)}:3`).fetchFn)).to.equal(0);
    });

    it('throws when the service fails, rather than reporting "safe"', async function() {
        let failed = false;
        await breachCount('password', fakeApi('', 503).fetchFn).catch(() => { failed = true; });
        expect(failed).to.be(true);
    });
});
