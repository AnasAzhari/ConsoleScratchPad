using System;
using System.IO;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Cryptography.KeyDerivation;
// using System.Security.Cryptography;
//using System.Security.Cryptography;



Console.WriteLine("Hello, World!");


// windows encrypt api

// await File.WriteAllTextAsync("d:\\mytext.txt","Testing 123");
// File.Encrypt("d:\\mytext.txt");


// windows data protection

byte[] original ={1,2,3,4,5};
// Console.WriteLine($"test : "+BitConverter.ToInt32(original));
//  DataProtectionScope dataProtectionScope = DataProtectionScope.CurrentUser;

DataProtectionScope scope = DataProtectionScope.CurrentUser;

byte[] encrypted = ProtectedData.Protect(original,null,scope);
// Console.WriteLine($"test : " + BitConverter.ToString(encrypted));
byte[] decrypted = ProtectedData.Unprotect(encrypted,null,scope);
// Console.WriteLine($"test : " + BitConverter.ToString(decrypted));


// Hashing

// hashing a file 
// byte[] hash ;
// using(Stream fs = File.OpenRead("d:\\fixkeluaran_tools.aspx"))
// {
// 	hash = SHA1.Create().ComputeHash(fs);
// 	Console.WriteLine($"test hash : " + BitConverter.ToString(hash));

// }

// hashing a password

byte[] datapw = System.Text.Encoding.UTF8.GetBytes("Myp4$$wording(_)");
byte[] hashpw= SHA256.Create().ComputeHash(datapw);
Console.WriteLine($"test hash SHA256: " + BitConverter.ToString(hashpw));


byte[] datapw2 = System.Text.Encoding.UTF8.GetBytes("Myp4$$wording(_)");
byte[] hashpw2= SHA256.Create().ComputeHash(datapw);
Console.WriteLine($"test hash SHA256: " + BitConverter.ToString(hashpw2));

// hash password + key derivation
byte[] encryptWSalt = KeyDerivation.Pbkdf2(
	password:"Myp4$$wording(_)",
	salt: System.Text.Encoding.UTF8.GetBytes("KarimKartun1&"),
	prf:KeyDerivationPrf.HMACSHA512,
	iterationCount:100,
	numBytesRequested:64
);
Console.WriteLine($"Salted Hash: " + BitConverter.ToString(encryptWSalt));

byte[] encryptWSalt2 = KeyDerivation.Pbkdf2(
	password:"Myp4$$wording(_)",
	salt: System.Text.Encoding.UTF8.GetBytes("KarimKartun2&"),
	prf:KeyDerivationPrf.HMACSHA512,
	iterationCount:100,
	numBytesRequested:64
);
Console.WriteLine($"Salted Hash: " + BitConverter.ToString(encryptWSalt2));



// Symmetric Encryption


byte[] key = {145,12,32,245,98,132,98,214,6,77,131,44,221,3,9,50};
byte[] iv = {15,122,132,5,93,198,44,31,9,39,241,49,250,188,80,7};

byte[] data = {1,2,3,6,12};
using (SymmetricAlgorithm algorithm = Aes.Create())
using (ICryptoTransform transform = algorithm.CreateEncryptor(key,iv))
using (Stream f =File.Create("D://encrypted.bin"))
using (Stream c = new CryptoStream(f,transform,CryptoStreamMode.Write))
	c.Write(data);

byte[] decrypted1 = new byte[5];
using (SymmetricAlgorithm algorithm = Aes.Create()) using (ICryptoTransform decryptor = algorithm.CreateDecryptor (key, iv))
using (Stream f = File.OpenRead ("encrypted.bin"))
using (Stream c = new CryptoStream (f, decryptor, CryptoStreamMode.Read))
	for (int b; (b = c.ReadByte()) > -1;) Console.Write (b + " ");











