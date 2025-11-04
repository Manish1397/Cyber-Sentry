import pandas as pd
import requests
from io import StringIO
import os

def download_phishing_dataset():
    """
    Download a large, real-world phishing dataset from multiple sources
    """
    print("="*70)
    print("📥 Downloading Large-Scale Phishing Dataset")
    print("="*70)
    
    all_urls = []
    all_labels = []
    
    # ========== SOURCE 1: Phishing URLs from GitHub ==========
    print("\n1️⃣ Downloading from Source 1 (Phishing URLs)...")
    try:
        url1 = "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt"
        response = requests.get(url1, timeout=30)
        if response.status_code == 200:
            phishing_urls = response.text.strip().split('\n')
            # Clean and filter URLs
            phishing_urls = [url.strip() for url in phishing_urls if url.strip() and url.startswith('http')]
            all_urls.extend(phishing_urls[:2000])  # Take first 2000
            all_labels.extend([1] * min(len(phishing_urls), 2000))
            print(f"   ✅ Downloaded {min(len(phishing_urls), 2000)} phishing URLs")
        else:
            print(f"   ⚠️ Failed to download from Source 1")
    except Exception as e:
        print(f"   ⚠️ Error with Source 1: {e}")
    
    # ========== SOURCE 2: Legitimate URLs (Alexa Top Sites) ==========
    print("\n2️⃣ Adding legitimate URLs (Top websites)...")
    legitimate_urls = [
        # Top 100 most visited websites
        'https://www.google.com', 'https://www.youtube.com', 'https://www.facebook.com',
        'https://www.baidu.com', 'https://www.wikipedia.org', 'https://www.yahoo.com',
        'https://www.reddit.com', 'https://www.amazon.com', 'https://www.twitter.com',
        'https://www.instagram.com', 'https://www.linkedin.com', 'https://www.netflix.com',
        'https://www.live.com', 'https://www.microsoft.com', 'https://www.office.com',
        'https://www.bing.com', 'https://www.twitch.tv', 'https://www.pinterest.com',
        'https://www.ebay.com', 'https://www.apple.com', 'https://www.stackoverflow.com',
        'https://www.github.com', 'https://www.spotify.com', 'https://www.wordpress.com',
        'https://www.adobe.com', 'https://www.paypal.com', 'https://www.imdb.com',
        'https://www.cnn.com', 'https://www.bbc.co.uk', 'https://www.nytimes.com',
        'https://www.tumblr.com', 'https://www.zoom.us', 'https://www.walmart.com',
        'https://www.craigslist.org', 'https://www.etsy.com', 'https://www.salesforce.com',
        'https://www.dropbox.com', 'https://www.medium.com', 'https://www.quora.com',
        'https://www.blogger.com', 'https://www.vimeo.com', 'https://www.soundcloud.com',
        'https://www.mozilla.org', 'https://www.ubuntu.com', 'https://www.python.org',
        'https://www.java.com', 'https://www.oracle.com', 'https://www.ibm.com',
        'https://www.cisco.com', 'https://www.dell.com', 'https://www.hp.com',
        
        # With subdomains and paths
        'https://mail.google.com', 'https://drive.google.com', 'https://docs.google.com',
        'https://maps.google.com', 'https://news.google.com', 'https://play.google.com',
        'https://accounts.google.com', 'https://www.google.com/search', 
        'https://www.youtube.com/watch', 'https://www.facebook.com/help',
        'https://www.amazon.com/gp/cart', 'https://www.reddit.com/r/python',
        'https://github.com/explore', 'https://stackoverflow.com/questions',
        'https://en.wikipedia.org/wiki/Main_Page', 'https://twitter.com/settings',
        'https://www.linkedin.com/jobs', 'https://www.netflix.com/browse',
        'https://support.microsoft.com', 'https://store.steampowered.com',
        
        # E-commerce
        'https://www.target.com', 'https://www.bestbuy.com', 'https://www.homedepot.com',
        'https://www.lowes.com', 'https://www.costco.com', 'https://www.ikea.com',
        'https://www.aliexpress.com', 'https://www.alibaba.com', 'https://www.taobao.com',
        
        # News & Media
        'https://www.theguardian.com', 'https://www.washingtonpost.com', 'https://www.reuters.com',
        'https://www.forbes.com', 'https://www.bloomberg.com', 'https://www.wsj.com',
        
        # Education
        'https://www.coursera.org', 'https://www.udemy.com', 'https://www.edx.org',
        'https://www.khanacademy.org', 'https://www.duolingo.com', 'https://www.codecademy.com',
        'https://www.udacity.com', 'https://www.skillshare.com', 'https://www.pluralsight.com',
        
        # Government
        'https://www.usa.gov', 'https://www.nih.gov', 'https://www.cdc.gov',
        'https://www.nasa.gov', 'https://www.whitehouse.gov', 'https://www.gov.uk',
        
        # Technology
        'https://www.techcrunch.com', 'https://www.wired.com', 'https://www.theverge.com',
        'https://www.arstechnica.com', 'https://www.engadget.com', 'https://www.cnet.com',
        
        # Banking (legitimate)
        'https://www.chase.com', 'https://www.bankofamerica.com', 'https://www.wellsfargo.com',
        'https://www.citibank.com', 'https://www.capitalone.com', 'https://www.usbank.com',
        
        # Cloud Services
        'https://www.icloud.com', 'https://onedrive.live.com', 'https://www.box.com',
        'https://www.aws.amazon.com', 'https://azure.microsoft.com', 'https://cloud.google.com',
    ]
    
    all_urls.extend(legitimate_urls)
    all_labels.extend([0] * len(legitimate_urls))
    print(f"   ✅ Added {len(legitimate_urls)} legitimate URLs")
    
    # ========== SOURCE 3: Generate Synthetic Phishing URLs ==========
    print("\n3️⃣ Generating synthetic phishing URLs...")
    
    # Brands commonly targeted
    brands = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix', 
              'facebook', 'instagram', 'twitter', 'linkedin', 'ebay', 'chase',
              'bankofamerica', 'wellsfargo', 'dropbox', 'spotify']
    
    # Phishing patterns
    phishing_patterns = [
        'http://{brand}-verify.tk',
        'http://secure-{brand}.ml',
        'http://{brand}-login.cf',
        'http://update-{brand}.ga',
        'http://{brand}-account.gq',
        'http://verify-{brand}-now.xyz',
        'http://{brand}-security.top',
        'http://confirm-{brand}.click',
        'http://{brand}.verify-account.tk',
        'http://account.{brand}.secure-login.ml',
        'http://{brand}-suspended.cf',
        'http://restore-{brand}.ga',
        'http://{brand}1.com',
        'http://{brand}s.com',
        'http://www.{brand}-.com',
        'http://{brand}.com-verify.tk',
        'http://signin-{brand}.com',
        'http://{brand}-help.ml',
        'http://support-{brand}.tk',
        'http://{brand}.com.security.ga',
    ]
    
    synthetic_phishing = []
    for brand in brands:
        for pattern in phishing_patterns:
            synthetic_phishing.append(pattern.format(brand=brand))
    
    all_urls.extend(synthetic_phishing)
    all_labels.extend([1] * len(synthetic_phishing))
    print(f"   ✅ Generated {len(synthetic_phishing)} synthetic phishing URLs")
    
    # ========== SOURCE 4: Add more variations ==========
    print("\n4️⃣ Adding phishing variations...")
    
    variations = []
    for brand in brands[:10]:  # Use first 10 brands
        variations.extend([
            f'http://{brand.replace("a", "4")}.com',  # Letter substitution
            f'http://{brand}00.com',  # Number addition
            f'http://{brand}-secure-login-verify-now.com',  # Long suspicious
            f'http://192.168.1.{hash(brand) % 255}/login',  # IP-based
            f'http://{brand}@phishing-site.tk',  # @ symbol trick
            f'http://bit.ly/verify-{brand}',  # Shortened URL
        ])
    
    all_urls.extend(variations)
    all_labels.extend([1] * len(variations))
    print(f"   ✅ Added {len(variations)} phishing variations")
    
    # ========== Create DataFrame ==========
    print("\n5️⃣ Creating dataset...")
    df = pd.DataFrame({
        'url': all_urls,
        'label': all_labels
    })
    
    # Remove duplicates
    df = df.drop_duplicates(subset=['url'])
    
    # Shuffle
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    # Save
    os.makedirs('dataset', exist_ok=True)
    df.to_csv('dataset/phishing_urls.csv', index=False)
    
    # Statistics
    print("\n" + "="*70)
    print("📊 DATASET STATISTICS")
    print("="*70)
    print(f"✅ Total URLs: {len(df):,}")
    print(f"✅ Legitimate URLs: {len(df[df['label']==0]):,} ({len(df[df['label']==0])/len(df)*100:.1f}%)")
    print(f"⚠️  Phishing URLs: {len(df[df['label']==1]):,} ({len(df[df['label']==1])/len(df)*100:.1f}%)")
    print(f"💾 Saved to: dataset/phishing_urls.csv")
    print("="*70)
    
    return df

if __name__ == "__main__":
    download_phishing_dataset()