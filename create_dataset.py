import pandas as pd
import random

def create_balanced_dataset():
    """Create a balanced dataset with legitimate and phishing URLs"""
    
    # ========== LEGITIMATE URLs ==========
    legitimate_urls = [
        # Major platforms
        'https://www.google.com',
        'https://www.youtube.com',
        'https://www.facebook.com',
        'https://www.amazon.com',
        'https://www.wikipedia.org',
        'https://www.twitter.com',
        'https://www.instagram.com',
        'https://www.linkedin.com',
        'https://www.reddit.com',
        'https://www.netflix.com',
        'https://www.microsoft.com',
        'https://www.apple.com',
        'https://www.github.com',
        'https://www.stackoverflow.com',
        'https://www.yahoo.com',
        'https://www.ebay.com',
        'https://www.paypal.com',
        'https://www.spotify.com',
        'https://www.adobe.com',
        'https://www.zoom.us',
        
        # With subdomains
        'https://mail.google.com',
        'https://drive.google.com',
        'https://docs.google.com',
        'https://accounts.google.com',
        'https://support.microsoft.com',
        'https://login.microsoftonline.com',
        'https://www.office.com',
        'https://outlook.live.com',
        'https://store.steampowered.com',
        'https://support.apple.com',
        
        # With paths
        'https://www.amazon.com/gp/cart/view.html',
        'https://www.github.com/explore',
        'https://www.youtube.com/watch?v=dQw4w9WgXcQ',
        'https://en.wikipedia.org/wiki/Machine_learning',
        'https://stackoverflow.com/questions/tagged/python',
        'https://www.facebook.com/help',
        'https://twitter.com/settings/account',
        'https://www.linkedin.com/jobs',
        'https://www.reddit.com/r/programming',
        'https://www.netflix.com/browse',
        
        # Education
        'https://www.coursera.org',
        'https://www.udemy.com',
        'https://www.edx.org',
        'https://www.khanacademy.org',
        'https://www.duolingo.com',
        
        # News
        'https://www.bbc.com',
        'https://www.cnn.com',
        'https://www.nytimes.com',
        'https://www.theguardian.com',
        'https://www.reuters.com',
        
        # Tech
        'https://www.android.com',
        'https://developer.mozilla.org',
        'https://www.w3schools.com',
        'https://www.hackerrank.com',
        'https://www.codecademy.com',
        
        # Shopping
        'https://www.walmart.com',
        'https://www.target.com',
        'https://www.bestbuy.com',
        'https://www.aliexpress.com',
        'https://www.etsy.com',
        
        # Government
        'https://www.usa.gov',
        'https://www.nih.gov',
        'https://www.cdc.gov',
        'https://www.nasa.gov',
        'https://www.whitehouse.gov',
    ]
    
    # ========== PHISHING URLs ==========
    phishing_urls = [
        # Misspelled domains
        'http://www.g00gle.com',
        'http://www.faceb00k.com',
        'http://www.amaz0n.com',
        'http://www.micros0ft.com',
        'http://www.app1e.com',
        'http://www.paypa1.com',
        'http://www.netf1ix.com',
        'http://www.yah00.com',
        'http://www.tw1tter.com',
        'http://www.1nstagram.com',
        
        # Suspicious subdomains
        'http://secure-login.google.com.verify-account.tk',
        'http://update-account.facebook.com-security.ml',
        'http://verify-identity.paypal.com-restore.cf',
        'http://confirm-account.amazon.com-secure.ga',
        'http://security-check.microsoft.com-verify.gq',
        'http://account-suspended.apple.com-unlock.xyz',
        'http://billing-update.netflix.com-confirm.top',
        'http://payment-verify.ebay.com-secure.click',
        'http://account-verify.instagram.com-confirm.link',
        'http://security-alert.linkedin.com-update.work',
        
        # IP-based URLs
        'http://192.168.1.100/login',
        'http://10.0.0.1/secure/verify',
        'http://172.16.0.1/account/confirm',
        'https://45.67.89.123/paypal/login',
        'http://123.45.67.89/banking/secure',
        
        # Suspicious paths with keywords
        'http://example.com/verify/account/login.php',
        'http://test-site.com/secure/banking/update.html',
        'http://mysite.com/confirm/identity/password.php',
        'http://website.com/suspended/account/restore.html',
        'http://random-site.com/validation/required/signin.php',
        'http://phishing-site.com/urgent/verify/now.html',
        'http://suspicious.com/security/alert/update.php',
        'http://fake-bank.com/login/authentication/confirm.html',
        'http://scam-site.com/account/locked/unlock.php',
        'http://malicious.com/payment/verification/required.html',
        
        # URL shortening + suspicious
        'http://bit.ly/2x8secure-paypal',
        'http://tinyurl.com/verify-account-now',
        'http://goo.gl/urgent-update-required',
        
        # With @ symbol
        'http://google.com@phishing-site.tk',
        'http://paypal.com@verify-account.ml',
        'http://amazon.com@secure-login.cf',
        
        # Long suspicious URLs
        'http://secure-verification-required-immediately.verify-account-now-or-suspended.tk/confirm.php',
        'http://urgent-action-required-verify-identity-confirm-account-details-now.ml/update.html',
        'http://your-account-has-been-temporarily-suspended-click-here-to-restore.ga/login.php',
        
        # Suspicious TLDs with legitimate brand names
        'http://paypal-secure.tk',
        'http://amazon-login.ml',
        'http://facebook-verify.cf',
        'http://netflix-billing.ga',
        'http://apple-id-verify.gq',
        'http://microsoft-update.xyz',
        'http://google-security.top',
        'http://instagram-confirm.click',
        'http://twitter-suspended.link',
        'http://linkedin-verify.work',
        
        # Multiple hyphens (suspicious)
        'http://verify-your-account-now.com',
        'http://secure-login-required.net',
        'http://urgent-update-needed.org',
        'http://confirm-your-identity-now.info',
        'http://account-verification-required.biz',
        
        # Hexadecimal/encoded URLs
        'http://example.com/login.php?redirect=%2F%2Fevil.com',
        'http://site.com/verify?next=http%3A%2F%2Fphishing.tk',
        'http://random.com/confirm?url=https%3A%2F%2Fmalicious.ml',
    ]
    
    # Create DataFrame
    data = []
    
    # Add legitimate URLs (label = 0)
    for url in legitimate_urls:
        data.append({'url': url, 'label': 0})
    
    # Add phishing URLs (label = 1)
    for url in phishing_urls:
        data.append({'url': url, 'label': 1})
    
    df = pd.DataFrame(data)
    
    # Shuffle the dataset
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Save to CSV
    df.to_csv('dataset/phishing_urls.csv', index=False)
    
    print(f"✅ Dataset created successfully!")
    print(f"📊 Total URLs: {len(df)}")
    print(f"✅ Legitimate URLs: {len(df[df['label']==0])}")
    print(f"⚠️  Phishing URLs: {len(df[df['label']==1])}")
    print(f"💾 Saved to: dataset/phishing_urls.csv")
    
    return df

if __name__ == "__main__":
    import os
    os.makedirs('dataset', exist_ok=True)
    create_balanced_dataset()