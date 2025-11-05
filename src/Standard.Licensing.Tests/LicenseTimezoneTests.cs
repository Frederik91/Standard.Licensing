//
// Copyright (c) 2012 - 2013 Nauck IT KG        http://www.nauck-it.de
// Copyright (c) 2018 - 2024 Junian Triajianto	https://www.junian.dev
//
// Author:
//  Daniel Nauck        <d.nauck(at)nauck-it.de>
//  Junian Triajianto
//
// Permission is hereby granted, free of charge, to any person obtaining
// a copy of this software and associated documentation files (the
// "Software"), to deal in the Software without restriction, including
// without limitation the rights to use, copy, modify, merge, publish,
// distribute, sublicense, and/or sell copies of the Software, and to
// permit persons to whom the Software is furnished to do so, subject to
// the following conditions:
//
// The above copyright notice and this permission notice shall be
// included in all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
// EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
// NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
// LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
// OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
// WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

using System;
using System.Linq;
using NUnit.Framework;
using Standard.Licensing.Validation;

namespace Standard.Licensing.Tests
{
    [TestFixture]
    public class LicenseTimezoneTests
    {
        private string passPhrase;
        private string privateKey;
        private string publicKey;

        [SetUp]
        public void Init()
        {
            passPhrase = Guid.NewGuid().ToString();
            var keyGenerator = Security.Cryptography.KeyGenerator.Create();
            var keyPair = keyGenerator.GenerateKeyPair();
            privateKey = keyPair.ToEncryptedPrivateKeyString(passPhrase);
            publicKey = keyPair.ToPublicKeyString();
        }

        [Test]
        public void License_With_1Hour_TTL_Should_Validate_Correctly_Across_Timezones()
        {
            // Simulate a server in UTC timezone generating a license with 1 hour TTL
            var serverTime = new DateTimeOffset(2025, 1, 15, 12, 0, 0, TimeSpan.Zero); // 12:00 UTC
            var expirationTime = serverTime.AddHours(1); // 13:00 UTC

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Trial)
                                 .ExpiresAt(expirationTime)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Client in Tokyo (UTC+9) checks at same moment: 12:00 UTC = 21:00 JST
            var clientTokyoTime = new DateTimeOffset(2025, 1, 15, 21, 0, 0, TimeSpan.FromHours(9));

            var validationResults = license
                .Validate()
                .ExpirationDate(clientTokyoTime)
                .AssertValidLicense().ToList();

            // License should still be valid - 1 hour remaining
            Assert.That(validationResults.Count(), Is.EqualTo(0), "License should be valid for Tokyo client");

            // Client in New York (UTC-5) checks at same moment: 12:00 UTC = 07:00 EST
            var clientNYTime = new DateTimeOffset(2025, 1, 15, 7, 0, 0, TimeSpan.FromHours(-5));

            validationResults = license
                .Validate()
                .ExpirationDate(clientNYTime)
                .AssertValidLicense().ToList();

            // License should still be valid - 1 hour remaining
            Assert.That(validationResults.Count(), Is.EqualTo(0), "License should be valid for NY client");
        }

        [Test]
        public void License_Should_Expire_At_Same_Instant_Across_All_Timezones()
        {
            // Server generates license expiring at specific UTC time
            var expirationTime = new DateTimeOffset(2025, 1, 15, 13, 0, 0, TimeSpan.Zero); // 13:00 UTC

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Trial)
                                 .ExpiresAt(expirationTime)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Tokyo client checks 1 minute after expiration (13:01 UTC = 22:01 JST)
            var clientTokyoTime = new DateTimeOffset(2025, 1, 15, 22, 1, 0, TimeSpan.FromHours(9));

            var validationResults = license
                .Validate()
                .ExpirationDate(clientTokyoTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(1), "License should be expired for Tokyo client");
            Assert.That(validationResults.FirstOrDefault(), Is.TypeOf<LicenseExpiredValidationFailure>());

            // New York client checks 1 minute after expiration (13:01 UTC = 08:01 EST)
            var clientNYTime = new DateTimeOffset(2025, 1, 15, 8, 1, 0, TimeSpan.FromHours(-5));

            validationResults = license
                .Validate()
                .ExpirationDate(clientNYTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(1), "License should be expired for NY client");
            Assert.That(validationResults.FirstOrDefault(), Is.TypeOf<LicenseExpiredValidationFailure>());

            // London client checks 1 minute after expiration (13:01 UTC = 13:01 GMT)
            var clientLondonTime = new DateTimeOffset(2025, 1, 15, 13, 1, 0, TimeSpan.Zero);

            validationResults = license
                .Validate()
                .ExpirationDate(clientLondonTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(1), "License should be expired for London client");
            Assert.That(validationResults.FirstOrDefault(), Is.TypeOf<LicenseExpiredValidationFailure>());
        }

        [Test]
        public void License_Created_In_PST_Should_Validate_Correctly_In_UTC()
        {
            // Server in Pacific Standard Time (UTC-8) creates license at 10:00 PST
            var serverTimePST = new DateTimeOffset(2025, 1, 15, 10, 0, 0, TimeSpan.FromHours(-8));
            var expirationTimePST = serverTimePST.AddHours(2); // Expires at 12:00 PST (20:00 UTC)

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Standard)
                                 .ExpiresAt(expirationTimePST)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Client in UTC checks at 19:00 UTC (11:00 PST) - should be valid
            var clientUTCTime = new DateTimeOffset(2025, 1, 15, 19, 0, 0, TimeSpan.Zero);

            var validationResults = license
                .Validate()
                .ExpirationDate(clientUTCTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(0), "License should be valid - 1 hour remaining");

            // Client in UTC checks at 21:00 UTC (13:00 PST) - should be expired
            clientUTCTime = new DateTimeOffset(2025, 1, 15, 21, 0, 0, TimeSpan.Zero);

            validationResults = license
                .Validate()
                .ExpirationDate(clientUTCTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(1), "License should be expired");
            Assert.That(validationResults.FirstOrDefault(), Is.TypeOf<LicenseExpiredValidationFailure>());
        }

        [Test]
        public void License_Serialization_Should_Preserve_Timezone_Information()
        {
            // Create license with specific timezone offset
            var originalExpiration = new DateTimeOffset(2025, 6, 15, 14, 30, 0, TimeSpan.FromHours(5.5)); // IST (India Standard Time)

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Trial)
                                 .ExpiresAt(originalExpiration)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Serialize to XML
            var licenseXml = license.ToString();

            // Deserialize
            var loadedLicense = License.Load(licenseXml);

            // Both should represent the same instant in time (UTC)
            Assert.That(loadedLicense.Expiration.ToUniversalTime(), Is.EqualTo(originalExpiration.ToUniversalTime()),
                "Deserialized license should have same expiration time in UTC");
        }

        [Test]
        public void Server_And_Client_In_Different_Timezones_Should_Agree_On_Remaining_Time()
        {
            // Server in EST (UTC-5) creates license at 09:00 EST (14:00 UTC)
            var serverTime = new DateTimeOffset(2025, 1, 15, 9, 0, 0, TimeSpan.FromHours(-5));
            var expirationTime = serverTime.AddHours(3); // Expires at 12:00 EST (17:00 UTC)

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Trial)
                                 .ExpiresAt(expirationTime)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Client in CET (UTC+1) checks at 15:00 CET (14:00 UTC)
            // This is the same instant as when server created the license
            var clientTime = new DateTimeOffset(2025, 1, 15, 15, 0, 0, TimeSpan.FromHours(1));

            // Calculate remaining time from client perspective
            var remainingTime = license.Expiration - clientTime;

            // Should have 3 hours remaining (same as server intended)
            Assert.That(remainingTime.TotalHours, Is.EqualTo(3).Within(0.001),
                "Client should see same TTL as server intended");

            var validationResults = license
                .Validate()
                .ExpirationDate(clientTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(0), "License should be valid");
        }

        [Test]
        public void License_With_Daylight_Saving_Time_Offset_Should_Validate_Correctly()
        {
            // Create license during DST period (UTC-4 for EDT)
            var expirationDuringDST = new DateTimeOffset(2025, 6, 15, 10, 0, 0, TimeSpan.FromHours(-4));

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Standard)
                                 .ExpiresAt(expirationDuringDST)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Validate with time just before expiration (in UTC terms)
            var checkTime = new DateTimeOffset(2025, 6, 15, 13, 59, 0, TimeSpan.Zero); // Just before 14:00 UTC

            var validationResults = license
                .Validate()
                .ExpirationDate(checkTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(0), "License should be valid");

            // Validate just after expiration
            checkTime = new DateTimeOffset(2025, 6, 15, 14, 1, 0, TimeSpan.Zero); // Just after 14:00 UTC

            validationResults = license
                .Validate()
                .ExpirationDate(checkTime)
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(1), "License should be expired");
        }

        [Test]
        public void License_Validation_Should_Work_With_DateTimeOffset_Now()
        {
            // Create a license that expires in 1 hour
            var expirationTime = DateTimeOffset.Now.AddHours(1);

            var license = License.New()
                                 .WithUniqueIdentifier(Guid.NewGuid())
                                 .As(LicenseType.Trial)
                                 .ExpiresAt(expirationTime)
                                 .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Validate with current time (should be valid)
            var validationResults = license
                .Validate()
                .ExpirationDate() // Uses DateTimeOffset.Now
                .AssertValidLicense().ToList();

            Assert.That(validationResults.Count(), Is.EqualTo(0), "License should be valid");
        }

        [Test]
        public void License_Expiration_Comparison_Should_Be_Timezone_Independent()
        {
            // Create two licenses with same absolute expiration time but different timezone representations
            var expirationUTC = new DateTimeOffset(2025, 3, 20, 18, 0, 0, TimeSpan.Zero); // 18:00 UTC
            var expirationJST = new DateTimeOffset(2025, 3, 21, 3, 0, 0, TimeSpan.FromHours(9)); // 03:00 JST (next day local time, same instant)

            var licenseUTC = License.New()
                                    .WithUniqueIdentifier(Guid.NewGuid())
                                    .As(LicenseType.Trial)
                                    .ExpiresAt(expirationUTC)
                                    .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            var licenseJST = License.New()
                                    .WithUniqueIdentifier(Guid.NewGuid())
                                    .As(LicenseType.Trial)
                                    .ExpiresAt(expirationJST)
                                    .CreateAndSignWithPrivateKey(privateKey, passPhrase);

            // Both should have the same expiration in UTC
            Assert.That(licenseUTC.Expiration.ToUniversalTime(), Is.EqualTo(licenseJST.Expiration.ToUniversalTime()),
                "Licenses created with same instant in different timezones should have same UTC expiration");

            // Validation at the same instant should produce same results
            var checkTime = new DateTimeOffset(2025, 3, 20, 17, 0, 0, TimeSpan.Zero); // 1 hour before expiration

            var resultsUTC = licenseUTC
                .Validate()
                .ExpirationDate(checkTime)
                .AssertValidLicense().ToList();

            var resultsJST = licenseJST
                .Validate()
                .ExpirationDate(checkTime)
                .AssertValidLicense().ToList();

            Assert.That(resultsUTC.Count(), Is.EqualTo(resultsJST.Count()),
                "Both licenses should have same validation result");
            Assert.That(resultsUTC.Count(), Is.EqualTo(0), "Both licenses should be valid");
        }
    }
}
