// A next key from the peer creates a new receive tagset. The previous one must stay valid
// until the peer really uses the new one: our reverse key might be lost.
// Built with -fno-access-control to put a session into the established state without a handshake.
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <string>
#include <vector>
#include <openssl/rand.h>
#include "api.h"
#include "Crypto.h"
#include "Destination.h"
#include "ECIESX25519AEADRatchetSession.h"
#include "I2PEndian.h"
#include "Timestamp.h"

using namespace i2p::garlic;

#define CHECK(cond) do { if (!(cond)) { \
	fprintf (stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #cond); return 1; } } while (0)

static void SendForwardKey (ECIESX25519AEADRatchetSession& session, std::shared_ptr<ReceiveRatchetTagSet> tagset, uint16_t keyID)
{
	i2p::crypto::X25519Keys keys;
	keys.GenerateKeys ();
	uint8_t block[35];
	block[0] = ECIESX25519_NEXT_KEY_KEY_PRESENT_FLAG | ECIESX25519_NEXT_KEY_REQUEST_REVERSE_KEY_FLAG;
	htobe16buf (block + 1, keyID);
	memcpy (block + 3, keys.GetPublicKey (), 32);
	session.HandleNextKey (block, sizeof (block), tagset);
}

// message with a padding block, encrypted by the peer for given index
static std::vector<uint8_t> CreateMessage (GarlicDestination& dest, RatchetTagSet peer, int index)
{
	std::vector<uint8_t> msg (8 + 16 + 16);
	RAND_bytes (msg.data (), 8); // tag, used as AD only
	uint8_t payload[16] = { eECIESx25519BlkPadding, 0, 13 }, key[32], nonce[12] = {};
	htole64buf (nonce + 4, index);
	peer.GetSymmKey (index, key);
	dest.AEADChaCha20Poly1305Encrypt (payload, 16, msg.data (), 8, key, nonce, msg.data () + 8, 32);
	return msg;
}

int main ()
{
	auto dir = std::filesystem::temp_directory_path () / "i2pd-test-ratchet-next-key";
	std::filesystem::create_directories (dir);
	std::string datadir = "--datadir=" + dir.string ();
	char name[] = "test";
	char * args[] = { name, datadir.data () };
	i2p::api::InitI2P (2, args, "test");

	boost::asio::io_context service;
	auto dest = std::make_shared<i2p::client::ClientDestination> (service,
		i2p::data::PrivateKeys::CreateRandomKeys (i2p::data::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519,
			i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, true), false);
	auto session = std::make_shared<ECIESX25519AEADRatchetSession> (dest.get (), false);
	session->m_State = ECIESX25519AEADRatchetSession::eSessionStateEstablished;
	auto first = std::make_shared<ReceiveRatchetTagSet> (session);
	uint8_t rootKey[32], k[32];
	RAND_bytes (rootKey, 32); RAND_bytes (k, 32);
	first->DHInitialize (rootKey, k);
	first->NextSessionTagRatchet ();
	const uint64_t later = i2p::util::GetSecondsSinceEpoch () + 100000;

	// too early
	SendForwardKey (*session, first, 0);
	CHECK (session->m_PendingNextReceiveTagset.expired ());

	// new tagset, but the peer doesn't use it yet
	for (int i = 0; i < ECIESX25519_MIN_RECEIVED_BEFORE_NEXT_KEY; i++) first->MessageReceived ();
	SendForwardKey (*session, first, 0);
	auto second = session->m_PendingNextReceiveTagset.lock ();
	CHECK (second);
	CHECK (!first->IsExpired (later));

	// only one can be pending
	SendForwardKey (*session, first, 1);
	CHECK (session->m_PendingNextReceiveTagset.lock () == second);

	// not used for too long: replaced by another one, its tags must not stay forever
	session->m_PendingNextReceiveTagsetTimestamp -= ECIESX25519_PENDING_NEXT_TAGSET_TIMEOUT;
	SendForwardKey (*session, first, 1);
	auto third = session->m_PendingNextReceiveTagset.lock ();
	CHECK (third && third != second);
	CHECK (second->IsExpired (later));
	CHECK (!first->IsExpired (later));

	// messages on the current tagset don't change anything
	auto msg = CreateMessage (*dest, *first, 0);
	CHECK (session->HandleNextMessage (msg.data (), msg.size (), first, 0));
	CHECK (!first->IsExpired (later));

	// a message that can't be decrypted doesn't count as used
	msg = CreateMessage (*dest, *third, 0);
	auto damaged = msg; damaged.back () ^= 1;
	RatchetTagSet peer = *third;
	CHECK (!session->HandleNextMessage (damaged.data (), damaged.size (), third, 0));
	CHECK (session->m_PendingNextReceiveTagset.lock () == third);
	CHECK (!first->IsExpired (later));

	// the peer switched: the previous one expires
	msg = CreateMessage (*dest, peer, 1);
	CHECK (session->HandleNextMessage (msg.data (), msg.size (), third, 1));
	CHECK (session->m_PendingNextReceiveTagset.expired ());
	CHECK (first->IsExpired (later));
	CHECK (!first->IsExpired (i2p::util::GetSecondsSinceEpoch ())); // delayed messages are still accepted
	CHECK (!third->IsExpired (later));

	session->Terminate ();
	std::error_code ec; std::filesystem::remove_all (dir, ec);
	return 0;
}
